use std::{env, fs, path::Path};

use josekit::{
    jws::{JwsHeader, ES256, HS256, RS256},
    jwt::{self, JwtPayload},
};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde_json::{json, Map, Value};

struct Keys {
    hs256: String,
    rsa_private: String,
    rsa_public: String,
    ec_private: String,
    ec_public: String,
}

type SignFn = fn(&Keys, &str, &Value) -> Result<String, String>;
type VerifyFn = fn(&Keys, &str, &str) -> Result<(), String>;

fn text<E: std::fmt::Debug + std::fmt::Display>(error: E) -> String {
    let message = format!("{error}");
    message.chars().take(200).collect()
}

fn jsonwebtoken_algorithm(alg: &str) -> Algorithm {
    match alg {
        "HS256" => Algorithm::HS256,
        "RS256" => Algorithm::RS256,
        _ => Algorithm::ES256,
    }
}

fn jsonwebtoken_sign(keys: &Keys, alg: &str, payload: &Value) -> Result<String, String> {
    let key = match alg {
        "HS256" => EncodingKey::from_secret(keys.hs256.as_bytes()).map_err(text)?,
        "RS256" => EncodingKey::from_rsa_pem(keys.rsa_private.as_bytes()).map_err(text)?,
        _ => EncodingKey::from_ec_pem(keys.ec_private.as_bytes()).map_err(text)?,
    };
    jsonwebtoken::encode(&Header::new(jsonwebtoken_algorithm(alg)), payload, &key).map_err(text)
}

fn jsonwebtoken_verify(keys: &Keys, alg: &str, token: &str) -> Result<(), String> {
    let key = match alg {
        "HS256" => DecodingKey::from_secret(keys.hs256.as_bytes()).map_err(text)?,
        "RS256" => DecodingKey::from_rsa_pem(keys.rsa_public.as_bytes()).map_err(text)?,
        _ => DecodingKey::from_ec_pem(keys.ec_public.as_bytes()).map_err(text)?,
    };
    let mut validation = Validation::new(jsonwebtoken_algorithm(alg));
    validation.validate_aud = false;
    validation.required_spec_claims.clear();
    jsonwebtoken::decode::<Value>(token, &key, &validation).map(|_| ()).map_err(text)
}

fn josekit_sign(keys: &Keys, alg: &str, payload: &Value) -> Result<String, String> {
    let mut header = JwsHeader::new();
    header.set_token_type("JWT");
    let claims: Map<String, Value> = payload.as_object().cloned().unwrap_or_default();
    let payload = JwtPayload::from_map(claims).map_err(text)?;
    match alg {
        "HS256" => jwt::encode_with_signer(&payload, &header, &HS256.signer_from_bytes(keys.hs256.as_bytes()).map_err(text)?),
        "RS256" => jwt::encode_with_signer(&payload, &header, &RS256.signer_from_pem(keys.rsa_private.as_bytes()).map_err(text)?),
        _ => jwt::encode_with_signer(&payload, &header, &ES256.signer_from_pem(keys.ec_private.as_bytes()).map_err(text)?),
    }
    .map_err(text)
}

fn josekit_verify(keys: &Keys, alg: &str, token: &str) -> Result<(), String> {
    match alg {
        "HS256" => jwt::decode_with_verifier(token, &HS256.verifier_from_bytes(keys.hs256.as_bytes()).map_err(text)?),
        "RS256" => jwt::decode_with_verifier(token, &RS256.verifier_from_pem(keys.rsa_public.as_bytes()).map_err(text)?),
        _ => jwt::decode_with_verifier(token, &ES256.verifier_from_pem(keys.ec_public.as_bytes()).map_err(text)?),
    }
    .map(|_| ())
    .map_err(text)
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
    let key = |name: &str| input["keys"][name].as_str().unwrap().to_string();
    let keys = Keys {
        hs256: key("hs256"),
        rsa_private: key("rsa_private"),
        rsa_public: key("rsa_public"),
        ec_private: key("ec_private"),
        ec_public: key("ec_public"),
    };

    let libraries: [(&str, SignFn, VerifyFn); 2] = [
        ("jsonwebtoken", jsonwebtoken_sign, jsonwebtoken_verify),
        ("josekit", josekit_sign, josekit_verify),
    ];

    let mut entries = Vec::new();
    for (name, sign, verify) in libraries {
        let mut entry = Map::new();
        entry.insert("name".into(), json!(name));
        entry.insert("version".into(), json!(locked_version(name)));
        match mode {
            "produce" => {
                let mut tokens = Map::new();
                let mut errors = Map::new();
                for alg in input["algorithms"].as_array().unwrap() {
                    let alg = alg.as_str().unwrap();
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
            }
            "verify" => {
                let verify_input: Value = serde_json::from_str(&fs::read_to_string(work.join("verify.json")).unwrap()).unwrap();
                let mut results = Map::new();
                for item in verify_input["tokens"].as_array().unwrap() {
                    let outcome = verify(&keys, item["alg"].as_str().unwrap(), item["token"].as_str().unwrap());
                    let result = match outcome {
                        Ok(()) => json!({ "ok": true }),
                        Err(error) => json!({ "ok": false, "error": error }),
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
