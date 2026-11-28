mod simple;

use std::{env, fs, path::Path};

use josekit::{
    jws::{JwsHeader, JwsSigner, JwsVerifier, EdDSA, ES256, ES256K, ES384, ES512, HS256, PS256, PS384, PS512, RS256, RS384, RS512},
    jwt::{self, JwtPayload, JwtPayloadValidator},
};
use jsonwebtoken::{
    jwk::{Jwk, JwkSet},
    Algorithm, DecodingKey, EncodingKey, Header, Validation,
};
use serde_json::{json, Map, Value};

struct Keys {
    input: Value,
}

impl Keys {
    fn family(&self, alg: &str) -> String {
        self.input["key_for_algorithm"][alg].as_str().unwrap().to_string()
    }

    fn secret(&self) -> Vec<u8> {
        self.input["keys"]["hmac"]["secret"].as_str().unwrap().as_bytes().to_vec()
    }

    fn pem(&self, alg: &str, signing: bool) -> Vec<u8> {
        let field = if signing { "private_pem" } else { "public_pem" };
        self.input["keys"][self.family(alg)][field].as_str().unwrap_or("").as_bytes().to_vec()
    }

    fn jwk(&self, alg: &str, signing: bool) -> Result<josekit::jwk::Jwk, String> {
        let field = if signing { "private_jwk" } else { "public_jwk" };
        let map = self.input["keys"][self.family(alg)][field].as_object().cloned().unwrap_or_default();
        josekit::jwk::Jwk::from_map(map).map_err(text)
    }
}

type SignFn = fn(&Keys, &str, &Value) -> Result<String, String>;
type VerifyFn = fn(&Keys, &str, &str) -> Result<(), String>;
type LoadSetFn = fn(&Value) -> Result<(), String>;
type LoadKeyFn = fn(&Value, &str) -> Result<(), String>;
type GithubFn = fn(&Value) -> Result<(), String>;

fn jsonwebtoken_load_set(jwks: &Value) -> Result<(), String> {
    serde_json::from_value::<JwkSet>(jwks.clone()).map(|_| ()).map_err(text)
}

fn jsonwebtoken_load_key(jwk: &Value, _alg: &str) -> Result<(), String> {
    let jwk: Jwk = serde_json::from_value(jwk.clone()).map_err(text)?;
    DecodingKey::from_jwk(&jwk).map(|_| ()).map_err(text)
}

fn jsonwebtoken_github(github: &Value) -> Result<(), String> {
    let set: JwkSet = serde_json::from_value(github["jwks"].clone()).map_err(text)?;
    let jwk = set.find(github["kid"].as_str().unwrap_or("")).ok_or("No key with the token's kid")?;
    let key = DecodingKey::from_jwk(jwk).map_err(text)?;
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_issuer(&[github["issuer"].as_str().unwrap_or("")]);
    validation.set_audience(&[github["audience"].as_str().unwrap_or("")]);
    jsonwebtoken::decode::<Value>(github["token"].as_str().unwrap_or(""), &key, &validation).map(|_| ()).map_err(text)
}

fn josekit_jwk(value: &Value) -> Result<josekit::jwk::Jwk, String> {
    josekit::jwk::Jwk::from_map(value.as_object().cloned().unwrap_or_default()).map_err(text)
}

fn josekit_load_set(jwks: &Value) -> Result<(), String> {
    josekit::jwk::JwkSet::from_map(jwks.as_object().cloned().unwrap_or_default()).map(|_| ()).map_err(text)
}

fn josekit_load_key(value: &Value, alg: &str) -> Result<(), String> {
    let jwk = josekit_jwk(value)?;
    let verifier: Result<Box<dyn JwsVerifier>, _> = match alg {
        "RS256" => RS256.verifier_from_jwk(&jwk).map(|v| Box::new(v) as Box<dyn JwsVerifier>),
        "RS384" => RS384.verifier_from_jwk(&jwk).map(|v| Box::new(v) as Box<dyn JwsVerifier>),
        "RS512" => RS512.verifier_from_jwk(&jwk).map(|v| Box::new(v) as Box<dyn JwsVerifier>),
        "PS256" => PS256.verifier_from_jwk(&jwk).map(|v| Box::new(v) as Box<dyn JwsVerifier>),
        "PS384" => PS384.verifier_from_jwk(&jwk).map(|v| Box::new(v) as Box<dyn JwsVerifier>),
        "PS512" => PS512.verifier_from_jwk(&jwk).map(|v| Box::new(v) as Box<dyn JwsVerifier>),
        "ES256" => ES256.verifier_from_jwk(&jwk).map(|v| Box::new(v) as Box<dyn JwsVerifier>),
        "ES384" => ES384.verifier_from_jwk(&jwk).map(|v| Box::new(v) as Box<dyn JwsVerifier>),
        "ES512" => ES512.verifier_from_jwk(&jwk).map(|v| Box::new(v) as Box<dyn JwsVerifier>),
        "ES256K" => ES256K.verifier_from_jwk(&jwk).map(|v| Box::new(v) as Box<dyn JwsVerifier>),
        "EdDSA" | "Ed25519" => EdDSA.verifier_from_jwk(&jwk).map(|v| Box::new(v) as Box<dyn JwsVerifier>),
        _ => return Ok(()),
    };
    verifier.map(|_| ()).map_err(text)
}

fn josekit_github(github: &Value) -> Result<(), String> {
    let kid = github["kid"].as_str().unwrap_or("");
    let jwk = github["jwks"]["keys"]
        .as_array()
        .and_then(|keys| keys.iter().find(|key| key["kid"].as_str() == Some(kid)))
        .ok_or("No key with the token's kid")?;
    let verifier = RS256.verifier_from_jwk(&josekit_jwk(jwk)?).map_err(text)?;
    let (payload, _) = jwt::decode_with_verifier(github["token"].as_str().unwrap_or(""), &verifier).map_err(text)?;
    let mut validator = JwtPayloadValidator::new();
    validator.set_base_time(std::time::SystemTime::now());
    validator.set_issuer(github["issuer"].as_str().unwrap_or(""));
    validator.set_audience(github["audience"].as_str().unwrap_or(""));
    validator.validate(&payload).map_err(text)
}

fn attempt(result: Result<(), String>) -> Value {
    match result {
        Ok(()) => json!({ "ok": true }),
        Err(error) => json!({ "ok": false, "error": error }),
    }
}

fn text<E: std::fmt::Display>(error: E) -> String {
    format!("{error}").chars().take(200).collect()
}

fn jsonwebtoken_algorithm(alg: &str) -> Result<Algorithm, String> {
    alg.parse::<Algorithm>().map_err(text)
}

fn jsonwebtoken_sign(keys: &Keys, alg: &str, payload: &Value) -> Result<String, String> {
    let key = match keys.family(alg).as_str() {
        "hmac" => EncodingKey::from_secret(&keys.secret()).map_err(text)?,
        "rsa" => EncodingKey::from_rsa_pem(&keys.pem(alg, true)).map_err(text)?,
        "ed25519" => EncodingKey::from_ed_pem(&keys.pem(alg, true)).map_err(text)?,
        _ => EncodingKey::from_ec_pem(&keys.pem(alg, true)).map_err(text)?,
    };
    jsonwebtoken::encode(&Header::new(jsonwebtoken_algorithm(alg)?), payload, &key).map_err(text)
}

fn jsonwebtoken_verify(keys: &Keys, alg: &str, token: &str) -> Result<(), String> {
    let key = match keys.family(alg).as_str() {
        "hmac" => DecodingKey::from_secret(&keys.secret()).map_err(text)?,
        "rsa" => DecodingKey::from_rsa_pem(&keys.pem(alg, false)).map_err(text)?,
        "ed25519" => DecodingKey::from_ed_pem(&keys.pem(alg, false)).map_err(text)?,
        _ => DecodingKey::from_ec_pem(&keys.pem(alg, false)).map_err(text)?,
    };
    let mut validation = Validation::new(jsonwebtoken_algorithm(alg)?);
    validation.validate_aud = false;
    validation.required_spec_claims.clear();
    jsonwebtoken::decode::<Value>(token, &key, &validation).map(|_| ()).map_err(text)
}

fn josekit_signer(keys: &Keys, alg: &str) -> Result<Box<dyn JwsSigner>, String> {
    let pem = keys.pem(alg, true);
    Ok(match alg {
        "HS256" => Box::new(HS256.signer_from_bytes(keys.secret()).map_err(text)?),
        "RS256" => Box::new(RS256.signer_from_pem(&pem).map_err(text)?),
        "PS256" => Box::new(PS256.signer_from_jwk(&keys.jwk(alg, true)?).map_err(text)?),
        "ES256" => Box::new(ES256.signer_from_pem(&pem).map_err(text)?),
        "ES384" => Box::new(ES384.signer_from_pem(&pem).map_err(text)?),
        "ES512" => Box::new(ES512.signer_from_pem(&pem).map_err(text)?),
        "EdDSA" => Box::new(EdDSA.signer_from_pem(&pem).map_err(text)?),
        _ => return Err(format!("Unsupported algorithm {alg}")),
    })
}

fn josekit_verifier(keys: &Keys, alg: &str) -> Result<Box<dyn JwsVerifier>, String> {
    let pem = keys.pem(alg, false);
    Ok(match alg {
        "HS256" => Box::new(HS256.verifier_from_bytes(keys.secret()).map_err(text)?),
        "RS256" => Box::new(RS256.verifier_from_pem(&pem).map_err(text)?),
        "PS256" => Box::new(PS256.verifier_from_jwk(&keys.jwk(alg, false)?).map_err(text)?),
        "ES256" => Box::new(ES256.verifier_from_pem(&pem).map_err(text)?),
        "ES384" => Box::new(ES384.verifier_from_pem(&pem).map_err(text)?),
        "ES512" => Box::new(ES512.verifier_from_pem(&pem).map_err(text)?),
        "EdDSA" => Box::new(EdDSA.verifier_from_pem(&pem).map_err(text)?),
        _ => return Err(format!("Unsupported algorithm {alg}")),
    })
}

fn josekit_sign(keys: &Keys, alg: &str, payload: &Value) -> Result<String, String> {
    let mut header = JwsHeader::new();
    header.set_token_type("JWT");
    let claims: Map<String, Value> = payload.as_object().cloned().unwrap_or_default();
    let payload = JwtPayload::from_map(claims).map_err(text)?;
    let signer = josekit_signer(keys, alg)?;
    jwt::encode_with_signer(&payload, &header, signer.as_ref()).map_err(text)
}

fn josekit_verify(keys: &Keys, alg: &str, token: &str) -> Result<(), String> {
    let verifier = josekit_verifier(keys, alg)?;
    jwt::decode_with_verifier(token, verifier.as_ref()).map(|_| ()).map_err(text)
}

fn locked_version(name: &str) -> String {
    let lock = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.lock"));
    let marker = format!("name = \"{name}\"\nversion = \"");
    lock.find(&marker)
        .and_then(|start| {
            let rest = &lock[start + marker.len()..];
            rest.find('"').map(|end| rest[..end].to_string())
        })
        .unwrap_or_else(|| "unknown".to_string())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let (mode, work) = (args[1].as_str(), Path::new(&args[2]));
    let input: Value = serde_json::from_str(&fs::read_to_string(work.join("input.json")).unwrap()).unwrap();
    let keys = Keys { input: input.clone() };

    let libraries: [(&str, &[&str], SignFn, VerifyFn, Option<LoadSetFn>, LoadKeyFn, GithubFn); 3] = [
        (
            "jsonwebtoken",
            &["HS256", "RS256", "PS256", "ES256", "ES384", "EdDSA"],
            jsonwebtoken_sign,
            jsonwebtoken_verify,
            Some(jsonwebtoken_load_set),
            jsonwebtoken_load_key,
            jsonwebtoken_github,
        ),
        (
            "josekit",
            &["HS256", "RS256", "PS256", "ES256", "ES384", "ES512", "EdDSA"],
            josekit_sign,
            josekit_verify,
            Some(josekit_load_set),
            josekit_load_key,
            josekit_github,
        ),
        (
            "jwt-simple",
            &["HS256", "RS256", "PS256", "ES256", "ES384", "EdDSA", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"],
            simple::sign,
            simple::verify,
            None,
            simple::load_key,
            simple::github,
        ),
    ];

    let mut entries = Vec::new();
    for (name, supported, sign, verify, load_set, load_key, github_verify) in libraries {
        let mut entry = Map::new();
        entry.insert("name".into(), json!(name));
        entry.insert("version".into(), json!(locked_version(name)));
        match mode {
            "produce" => {
                let mut tokens = Map::new();
                let mut errors = Map::new();
                let mut unsupported = Vec::new();
                for alg in input["algorithms"].as_array().unwrap() {
                    let alg = alg.as_str().unwrap();
                    if !supported.contains(&alg) {
                        unsupported.push(alg.to_string());
                        continue;
                    }
                    let signed: Result<Vec<String>, String> =
                        input["payloads"].as_array().unwrap().iter().map(|payload| sign(&keys, alg, payload)).collect();
                    match signed {
                        Ok(list) => {
                            tokens.insert(alg.into(), json!(list));
                        }
                        Err(error) => {
                            errors.insert(alg.into(), json!(error));
                        }
                    }
                }
                entry.insert("tokens".into(), Value::Object(tokens));
                entry.insert("errors".into(), Value::Object(errors));
                entry.insert("unsupported".into(), json!(unsupported));
            }
            "verify" => {
                let verify_input: Value = serde_json::from_str(&fs::read_to_string(work.join("verify.json")).unwrap()).unwrap();
                let mut results = Map::new();
                for item in verify_input["tokens"].as_array().unwrap() {
                    let alg = item["alg"].as_str().unwrap();
                    let result = if !supported.contains(&alg) {
                        json!({ "ok": false, "unsupported": true })
                    } else {
                        match verify(&keys, alg, item["token"].as_str().unwrap()) {
                            Ok(()) => json!({ "ok": true }),
                            Err(error) => json!({ "ok": false, "error": error }),
                        }
                    };
                    results.insert(item["id"].as_str().unwrap().into(), result);
                }
                entry.insert("results".into(), Value::Object(results));
            }
            "keys" => {
                let github: Value = serde_json::from_str(&fs::read_to_string(work.join("github-token.json")).unwrap()).unwrap();
                let keysets: Value = serde_json::from_str(&fs::read_to_string(work.join("keysets.json")).unwrap()).unwrap();
                let github_result = match github["error"].as_str() {
                    Some(error) => json!({ "ok": false, "error": error }),
                    None => attempt(github_verify(&github)),
                };
                entry.insert("github".into(), github_result);
                let mut sets = Map::new();
                for provider in keysets["providers"].as_array().unwrap() {
                    let jwks = &provider["jwks"];
                    let algorithms = provider["algorithms"].as_array().cloned().unwrap_or_default();
                    let keys: Vec<Value> = jwks["keys"]
                        .as_array()
                        .cloned()
                        .unwrap_or_default()
                        .iter()
                        .enumerate()
                        .map(|(index, key)| attempt(load_key(key, algorithms.get(index).and_then(|alg| alg.as_str()).unwrap_or(""))))
                        .collect();
                    let mut loaded = match load_set {
                        Some(load_set) => attempt(load_set(jwks)),
                        None => json!({ "ok": false, "unsupported": true }),
                    };
                    loaded["keys"] = json!(keys);
                    sets.insert(provider["provider"].as_str().unwrap().into(), loaded);
                }
                entry.insert("jwks".into(), Value::Object(sets));
            }
            _ => panic!("Unknown mode {mode}"),
        }
        entries.push(Value::Object(entry));
    }

    let directory = work.join(match mode {
        "produce" => "produced",
        "verify" => "verified",
        _ => "loaded",
    });
    fs::create_dir_all(&directory).unwrap();
    let output = json!({ "language": "rust", "libraries": entries });
    fs::write(directory.join("rust.json"), serde_json::to_string_pretty(&output).unwrap()).unwrap();
}
