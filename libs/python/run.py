import json
import os
import sys
from importlib.metadata import version

import jwt as pyjwt
from jose import jwt as python_jose_jwt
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


LIBRARIES = [
    {
        "name": "PyJWT",
        "algorithms": [alg for alg in ALL if alg != "Ed25519"],
        "sign": lambda alg, payload: pyjwt.encode(payload, pem_key(alg, "sign"), algorithm=alg),
        "verify": lambda alg, token: pyjwt.decode(token, pem_key(alg, "verify"), algorithms=[alg]),
    },
    {
        "name": "jwcrypto",
        "algorithms": ALL + ML_DSA,
        "sign": jwcrypto_sign,
        "verify": jwcrypto_verify,
    },
    {
        "name": "joserfc",
        "algorithms": ALL,
        "sign": lambda alg, payload: joserfc_jwt.encode({"alg": alg, "typ": "JWT"}, payload, joserfc_key(alg, "sign"), algorithms=[alg]),
        "verify": lambda alg, token: joserfc_jwt.decode(token, joserfc_key(alg, "verify"), algorithms=[alg]),
    },
    {
        "name": "python-jose",
        "algorithms": ["HS256", "RS256", "ES256", "ES384", "ES512"],
        "sign": lambda alg, payload: python_jose_jwt.encode(payload, pem_key(alg, "sign"), algorithm=alg),
        "verify": lambda alg, token: python_jose_jwt.decode(token, pem_key(alg, "verify"), algorithms=[alg]),
    },
]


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
    else:
        sys.exit(f"Unknown mode {mode}")
    results.append(entry)

directory = os.path.join(work, "produced" if mode == "produce" else "verified")
os.makedirs(directory, exist_ok=True)
with open(os.path.join(directory, "python.json"), "w") as f:
    json.dump({"language": "python", "libraries": results}, f, indent=2)
