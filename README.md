# JWT interop

Checks how JWT libraries in different languages handle each other's tokens, and how strictly they decode tokens that aren't written the way RFC 7515 says.

## What it checks

1. **Tokens each library creates.** Every library signs the same payloads with each of HS256, RS256, PS256, ES256, ES384, ES512, EdDSA, Ed25519 ([RFC 9864](https://www.rfc-editor.org/rfc/rfc9864)), and the post-quantum ML-DSA-44, ML-DSA-65 and ML-DSA-87 ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964)) it supports. ML-DSA keys are given as seed-only PKCS#8 and SPKI PEMs, and as `AKP` JWKs. Each token is checked for being base64url without padding, and for naming the algorithm that was asked for in its header.
2. **Tokens from every other library.** Every library verifies a sample of the tokens the others created.
3. **Known attacks.** Every library must reject
   - a token with `alg` set to `none` and no signature ([RFC 7518, section 3.6](https://www.rfc-editor.org/rfc/rfc7518#section-3.6)),
   - an HS256 token whose HMAC secret is the RSA or EC public key, given to a library set up for RS256 or ES256 ([RFC 8725, section 3.1](https://www.rfc-editor.org/rfc/rfc8725#section-3.1)),
   - an ES256, ES384 and ES512 signature of all zero bytes, the bug behind CVE-2022-21449,
   - a token signed with another key that it carries in its `jwk` header, the bug behind CVE-2018-0114 ([RFC 7515, section 10.3](https://www.rfc-editor.org/rfc/rfc7515#section-10.3)).
4. **The same token written in different ways.** Every library tries to verify an HS256, RS256 and ES256 token that is
   - written normally,
   - given a padded signature,
   - given `+` and `/` in the signature,
   - padded in all three parts, as AWS Application Load Balancer does,
   - written in standard Base64 in all three parts,
   - given a signature whose unused low bits are set ([RFC 4648, section 3.5](https://www.rfc-editor.org/rfc/rfc4648#section-3.5)),
   - given a line break in the signature,
   - followed by a `.`.
5. **Other edge cases.** Every library tries to verify HS256 tokens
   - whose `crit` header lists an unknown extension, is empty, or lists `alg`,
   - whose `alg` is written in another case, `hs256` (and `ED25519` for Ed25519), or is missing,
   - whose `nbf` is in the future,
   - whose `sub` claim is not valid UTF-8.
6. **Unusual signatures.** Every library tries to verify
   - an ES256 token with a high `s` value, one with a DER-encoded signature, and one with `r` and `s` written as 33 bytes each,
   - an RS256 token whose signature starts with a zero byte, written without it,
   - a PS256 token with an empty salt, and one with the longest possible salt.

   Every hand-built token except the attacks carries a valid signature over its parts exactly as written.
7. **Repeated names.** Every library tries HS256 tokens that repeat `alg` in the header or `exp` in the payload, with one copy valid and the other wrong. RFC 7515 and RFC 7519 allow rejecting the token or using the last value, and the report shows which one each library does, or whether it uses the first value. An expired token shows which libraries check `exp` at all.
8. **Nested tokens.** Every library tries, with its normal decode call, an HS256 token with `cty: JWT` whose payload is another HS256 token, one whose inner token has a wrong signature, and one whose inner token is unsigned. A token whose payload isn't JSON shows which libraries hand back any payload as it is.
9. **JWKS from identity providers.** For the public keys of well-known providers, the report lists the key types and sizes, the `alg` and `use` values, certificates and thumbprints, and members outside the RFCs. Values that should be base64url are checked for padding and the standard alphabet.
10. **Loading those keys.** Every library that reads JWKs loads each provider's key set, and each key in it on its own. RFC 7517 says a library should skip keys it doesn't understand, so one unusual key shouldn't stop the whole set from loading.
11. **A real token.** A separate job gets a GitHub Actions OIDC token, and every library verifies it against the JWKS GitHub publishes. Only that job has `id-token: write`, so the freshly installed libraries never run with permission to request tokens.

The report explains why each check matters, with a link to the RFC section behind it, and shows when each installed library version was released.

## Libraries

| Language | Libraries |
| --- | --- |
| Node.js | [jsonwebtoken](https://github.com/auth0/node-jsonwebtoken), [jose](https://github.com/panva/jose), [fast-jwt](https://github.com/nearform/fast-jwt) |
| Python | [PyJWT](https://github.com/jpadilla/pyjwt), [jwcrypto](https://github.com/latchset/jwcrypto), [joserfc](https://github.com/authlib/joserfc), [python-jose](https://github.com/mpdavis/python-jose) |
| Go | [golang-jwt](https://github.com/golang-jwt/jwt), [go-jose](https://github.com/go-jose/go-jose), [jwx](https://github.com/lestrrat-go/jwx) |
| Java | [jjwt](https://github.com/jwtk/jjwt), [nimbus-jose-jwt](https://connect2id.com/products/nimbus-jose-jwt), [java-jwt](https://github.com/auth0/java-jwt), [jose4j](https://bitbucket.org/b_c/jose4j), [fusionauth-jwt](https://github.com/FusionAuth/fusionauth-jwt) |
| .NET | [Microsoft.IdentityModel.JsonWebTokens and System.IdentityModel.Tokens.Jwt](https://github.com/AzureAD/azure-activedirectory-identitymodel-extensions-for-dotnet), [jose-jwt](https://github.com/dvsekhvalnov/jose-jwt), [JWT](https://github.com/jwt-dotnet/jwt) |
| PHP | [firebase/php-jwt](https://github.com/firebase/php-jwt), [lcobucci/jwt](https://github.com/lcobucci/jwt), [web-token/jwt-library](https://github.com/web-token/jwt-library) |
| Rust | [jsonwebtoken](https://github.com/Keats/jsonwebtoken), [josekit](https://github.com/hidekatsu-izuno/josekit-rs), [jwt-simple](https://github.com/jedisct1/rust-jwt-simple) |
| C++ | [jwt-cpp](https://github.com/Thalhammer/jwt-cpp) |
| Swift | [jwt-kit](https://github.com/vapor/jwt-kit) |
| C | [libjwt](https://github.com/benmcollins/libjwt), built with its experimental ML-DSA support |
| Elixir | [erlang-jose](https://github.com/potatosalad/erlang-jose), [Joken](https://github.com/joken-elixir/joken) |
| Lua | [lua-resty-jwt](https://github.com/cdbattags/lua-resty-jwt), run in OpenResty |
| Ruby | [jwt](https://github.com/jwt/ruby-jwt) with [jwt-eddsa](https://github.com/jwt/ruby-jwt-eddsa), [json-jwt](https://github.com/nov/json-jwt), and the ML-DSA extensions [jwt-pq](https://github.com/marcelopazzo/jwt-pq) and [pq_crypto-jwt](https://github.com/roman-haidarov/pq_crypto-jwt), each in its own process |

The latest release of each library is installed on every run.

## Results

The results are published at [jwt-interop.antman.dev](https://jwt-interop.antman.dev). The front page says what the project does, sums up the latest run in a few sentences, gives each check a tab, and lists every earlier run. The Libraries page lists each library with its package and the checks where it did not do what the RFCs require. Each run shows what changed since the one before: library versions, how libraries behave, and the keys identity providers publish.

The [Interop workflow](../../actions/workflows/interop.yml) runs every Monday and on every push. After a run on `main`, it adds the run's `results.json` to the [`results`](../../tree/results) branch and rebuilds the site from all recorded runs with `bin/site.rb`. Each run's summary also shows the report, and the report is attached to the run as `REPORT.md` and `results.json`.

## Running it locally

Install the toolchains for the languages you want, then:

```sh
ruby bin/prepare.rb work

bin/install ruby
bin/run ruby produce work

ruby bin/gather.rb work
bin/run ruby verify work

ruby bin/jwks.rb work
ruby bin/results.rb work work/results.json
ruby bin/report.rb work/results.json > REPORT.md
```

To build the site locally, put one or more `results.json` files in `history/runs/` and run `ruby bin/site.rb history _site`.

Run `bin/install` and `bin/run` for each language in `libs/` you want to include.

## How a runner works

Each directory in `libs/` has a runner that takes a mode and a work directory:

- `produce` reads `input.json` and writes `produced/<language>.json` with the tokens each library created.
- `verify` reads `input.json` and `verify.json` and writes `verified/<language>.json` with whether each library accepted each token.

`input.json` holds freshly generated test keys, the payloads to sign and the hand-built tokens. `verify.json` holds the hand-built tokens plus a sample of the tokens from every library. To add a library, add it to the runner for its language and to the table above.
