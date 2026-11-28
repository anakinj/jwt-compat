use std::{env, fs, path::Path};

use josekit::{
    jws::{JwsHeader, JwsSigner, JwsVerifier, EdDSA, ES256, ES384, ES512, HS256, PS256, RS256},
    jwt::{self, JwtPayload},
};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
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

    let libraries: [(&str, &[&str], SignFn, VerifyFn); 2] = [
        ("jsonwebtoken", &["HS256", "RS256", "PS256", "ES256", "ES384", "EdDSA"], jsonwebtoken_sign, jsonwebtoken_verify),
        ("josekit", &["HS256", "RS256", "PS256", "ES256", "ES384", "ES512", "EdDSA"], josekit_sign, josekit_verify),
    ];

    let mut entries = Vec::new();
    for (name, supported, sign, verify) in libraries {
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
            _ => panic!("Unknown mode {mode}"),
        }
        entries.push(Value::Object(entry));
    }

    let directory = work.join(if mode == "produce" { "produced" } else { "verified" });
    fs::create_dir_all(&directory).unwrap();
    let output = json!({ "language": "rust", "libraries": entries });
    fs::write(directory.join("rust.json"), serde_json::to_string_pretty(&output).unwrap()).unwrap();
}
