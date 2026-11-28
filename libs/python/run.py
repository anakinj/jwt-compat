import base64
import json
import os
import sys
from importlib.metadata import version

import jwt as pyjwt
from jose import jwt as python_jose_jwt
from joserfc import jwt as joserfc_jwt
from joserfc.jwk import ECKey, OctKey, RSAKey
from jwcrypto import jwk as jwcrypto_jwk
from jwcrypto import jwt as jwcrypto_jwt

mode, work = sys.argv[1], sys.argv[2]
with open(os.path.join(work, "input.json")) as f:
    inp = json.load(f)
keys = inp["keys"]

SIGNING_KEYS = {"HS256": keys["hs256"], "RS256": keys["rsa_private"], "ES256": keys["ec_private"]}
VERIFICATION_KEYS = {"HS256": keys["hs256"], "RS256": keys["rsa_public"], "ES256": keys["ec_public"]}


def key_for(alg, use):
    return (SIGNING_KEYS if use == "sign" else VERIFICATION_KEYS)[alg]


def jwcrypto_key(alg, use):
    if alg == "HS256":
        secret = base64.urlsafe_b64encode(keys["hs256"].encode()).rstrip(b"=").decode()
        return jwcrypto_jwk.JWK(kty="oct", k=secret)
    return jwcrypto_jwk.JWK.from_pem(key_for(alg, use).encode())


def jwcrypto_sign(alg, payload):
    token = jwcrypto_jwt.JWT(header={"alg": alg, "typ": "JWT"}, claims=payload)
    token.make_signed_token(jwcrypto_key(alg, "sign"))
    return token.serialize()


def jwcrypto_verify(alg, token):
    jwcrypto_jwt.JWT(jwt=token, key=jwcrypto_key(alg, "verify"), algs=[alg])


def joserfc_key(alg, use):
    if alg == "HS256":
        return OctKey.import_key(keys["hs256"])
    return (RSAKey if alg == "RS256" else ECKey).import_key(key_for(alg, use))


LIBRARIES = [
    {
        "name": "PyJWT",
        "sign": lambda alg, payload: pyjwt.encode(payload, key_for(alg, "sign"), algorithm=alg),
        "verify": lambda alg, token: pyjwt.decode(token, key_for(alg, "verify"), algorithms=[alg]),
    },
    {
        "name": "jwcrypto",
        "sign": jwcrypto_sign,
        "verify": jwcrypto_verify,
    },
    {
        "name": "joserfc",
        "sign": lambda alg, payload: joserfc_jwt.encode({"alg": alg, "typ": "JWT"}, payload, joserfc_key(alg, "sign")),
        "verify": lambda alg, token: joserfc_jwt.decode(token, joserfc_key(alg, "verify"), algorithms=[alg]),
    },
    {
        "name": "python-jose",
        "sign": lambda alg, payload: python_jose_jwt.encode(payload, key_for(alg, "sign"), algorithm=alg),
        "verify": lambda alg, token: python_jose_jwt.decode(token, key_for(alg, "verify"), algorithms=[alg]),
    },
]


def message(error):
    return f"{type(error).__name__}: {error}"[:200]


results = []
for library in LIBRARIES:
    entry = {"name": library["name"], "version": version(library["name"])}
    if mode == "produce":
        entry["tokens"] = {}
        entry["errors"] = {}
        for alg in inp["algorithms"]:
            try:
                entry["tokens"][alg] = [library["sign"](alg, dict(payload)) for payload in inp["payloads"]]
            except Exception as error:
                entry["errors"][alg] = message(error)
    elif mode == "verify":
        with open(os.path.join(work, "verify.json")) as f:
            tokens = json.load(f)["tokens"]
        entry["results"] = {}
        for item in tokens:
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
