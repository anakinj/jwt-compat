import json
import os
import sys
from importlib.metadata import version

import jwt as pyjwt
from jose import jwt as python_jose_jwt
from jose import jwk as python_jose_jwk
from joserfc import jwk as joserfc_jwk
from joserfc import jwt as joserfc_jwt
from joserfc.jwk import ECKey, OctKey, OKPKey, RSAKey
from jwcrypto import jwk as jwcrypto_jwk
from jwcrypto import jwt as jwcrypto_jwt

mode, work = sys.argv[1], sys.argv[2]
with open(os.path.join(work, "input.json")) as f:
    inp = json.load(f)
keys = inp["keys"]
key_names = inp["key_for_algorithm"]

ALL = ["HS256", "RS256", "PS256", "ES256", "ES384", "ES512", "EdDSA", "Ed25519"]
ML_DSA = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]


def pem_key(alg, use):
    entry = keys[key_names[alg]]
    if key_names[alg] == "hmac":
        return entry["secret"]
    return entry["private_pem"] if use == "sign" else entry["public_pem"]


def jwk_key(alg, use):
    entry = keys[key_names[alg]]
    return entry["private_jwk"] if use == "sign" else entry["public_jwk"]


def jwcrypto_key(alg, use):
    if key_names[alg] == "hmac":
        return jwcrypto_jwk.JWK.from_password(keys["hmac"]["secret"])
    return jwcrypto_jwk.JWK(**jwk_key(alg, use))


def jwcrypto_sign(alg, payload):
    token = jwcrypto_jwt.JWT(header={"alg": alg, "typ": "JWT"}, claims=payload)
    token.make_signed_token(jwcrypto_key(alg, "sign"))
    return token.serialize()


def jwcrypto_verify(alg, token):
    jwcrypto_jwt.JWT(jwt=token, key=jwcrypto_key(alg, "verify"), algs=[alg])


def joserfc_key(alg, use):
    name = key_names[alg]
    if name == "hmac":
        return OctKey.import_key(keys["hmac"]["secret"])
    cls = {"rsa": RSAKey, "ed25519": OKPKey}.get(name, ECKey)
    return cls.import_key(pem_key(alg, use))


def pyjwt_github(github):
    key = next(key for key in pyjwt.PyJWKSet.from_dict(github["jwks"]).keys if key.key_id == github["kid"])
    pyjwt.decode(github["token"], key.key, algorithms=["RS256"], audience=github["audience"], issuer=github["issuer"])


def jwcrypto_github(github):
    jwcrypto_jwt.JWT(
        jwt=github["token"],
        key=jwcrypto_jwk.JWKSet.from_json(json.dumps(github["jwks"])),
        algs=["RS256"],
        check_claims={"iss": github["issuer"], "aud": github["audience"], "exp": None},
    )


def joserfc_github(github):
    token = joserfc_jwt.decode(github["token"], joserfc_jwk.KeySet.import_key_set(github["jwks"]), algorithms=["RS256"])
    registry = joserfc_jwt.JWTClaimsRegistry(
        iss={"essential": True, "value": github["issuer"]},
        aud={"essential": True, "value": github["audience"]},
        exp={"essential": True},
    )
    registry.validate(token.claims)


LIBRARIES = [
    {
        "name": "PyJWT",
        "algorithms": [alg for alg in ALL if alg != "Ed25519"],
        "sign": lambda alg, payload: pyjwt.encode(payload, pem_key(alg, "sign"), algorithm=alg),
        "verify": lambda alg, token: pyjwt.decode(token, pem_key(alg, "verify"), algorithms=[alg]),
        "load_set": pyjwt.PyJWKSet.from_dict,
        "load_key": lambda jwk, alg: pyjwt.PyJWK(jwk),
        "github": pyjwt_github,
    },
    {
        "name": "jwcrypto",
        "algorithms": ALL + ML_DSA,
        "sign": jwcrypto_sign,
        "verify": jwcrypto_verify,
        "load_set": lambda jwks: jwcrypto_jwk.JWKSet.from_json(json.dumps(jwks)),
        "load_key": lambda jwk, alg: jwcrypto_jwk.JWK(**jwk),
        "github": jwcrypto_github,
    },
    {
        "name": "joserfc",
        "algorithms": ALL,
        "sign": lambda alg, payload: joserfc_jwt.encode({"alg": alg, "typ": "JWT"}, payload, joserfc_key(alg, "sign"), algorithms=[alg]),
        "verify": lambda alg, token: joserfc_jwt.decode(token, joserfc_key(alg, "verify"), algorithms=[alg]),
        "load_set": joserfc_jwk.KeySet.import_key_set,
        "load_key": lambda jwk, alg: joserfc_jwk.import_key(jwk),
        "github": joserfc_github,
    },
    {
        "name": "python-jose",
        "algorithms": ["HS256", "RS256", "ES256", "ES384", "ES512"],
        "sign": lambda alg, payload: python_jose_jwt.encode(payload, pem_key(alg, "sign"), algorithm=alg),
        "verify": lambda alg, token: python_jose_jwt.decode(token, pem_key(alg, "verify"), algorithms=[alg]),
        "load_key": lambda jwk, alg: python_jose_jwk.construct(jwk, alg),
        "github": lambda github: python_jose_jwt.decode(
            github["token"], github["jwks"], algorithms=["RS256"], audience=github["audience"], issuer=github["issuer"]
        ),
    },
]


def attempt(action):
    try:
        action()
        return {"ok": True}
    except Exception as error:
        return {"ok": False, "error": message(error)}


def message(error):
    return f"{type(error).__name__}: {error}"[:200]


results = []
for library in LIBRARIES:
    supported = library["algorithms"]
    entry = {"name": library["name"], "version": version(library["name"])}
    if mode == "produce":
        entry["tokens"] = {}
        entry["errors"] = {}
        entry["unsupported"] = [alg for alg in inp["algorithms"] if alg not in supported]
        for alg in inp["algorithms"]:
            if alg not in supported:
                continue
            try:
                entry["tokens"][alg] = [library["sign"](alg, dict(payload)) for payload in inp["payloads"]]
            except Exception as error:
                entry["errors"][alg] = message(error)
    elif mode == "verify":
        with open(os.path.join(work, "verify.json")) as f:
            tokens = json.load(f)["tokens"]
        entry["results"] = {}
        for item in tokens:
            if item["alg"] not in supported:
                entry["results"][item["id"]] = {"ok": False, "unsupported": True}
                continue
            try:
                library["verify"](item["alg"], item["token"])
                entry["results"][item["id"]] = {"ok": True}
            except Exception as error:
                entry["results"][item["id"]] = {"ok": False, "error": message(error)}
    elif mode == "keys":
        with open(os.path.join(work, "github-token.json")) as f:
            github = json.load(f)
        with open(os.path.join(work, "keysets.json")) as f:
            providers = json.load(f)["providers"]
        if github.get("error"):
            entry["github"] = {"ok": False, "error": github["error"]}
        else:
            entry["github"] = attempt(lambda: library["github"](github))
        if "load_key" in library:
            entry["jwks"] = {}
            for provider in providers:
                keys = [
                    attempt(lambda jwk=jwk, alg=alg: library["load_key"](jwk, alg))
                    for jwk, alg in zip(provider["jwks"]["keys"], provider["algorithms"])
                ]
                if "load_set" in library:
                    loaded = attempt(lambda: library["load_set"](provider["jwks"]))
                else:
                    loaded = {"ok": False, "unsupported": True}
                entry["jwks"][provider["provider"]] = {**loaded, "keys": keys}
        else:
            entry["jwks_unsupported"] = True
    else:
        sys.exit(f"Unknown mode {mode}")
    results.append(entry)

directory = os.path.join(work, {"produce": "produced", "verify": "verified", "keys": "loaded"}[mode])
os.makedirs(directory, exist_ok=True)
with open(os.path.join(directory, "python.json"), "w") as f:
    json.dump({"language": "python", "libraries": results}, f, indent=2)
