package main

import (
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"time"

	gojose "github.com/go-jose/go-jose/v4"
	gojosejwt "github.com/go-jose/go-jose/v4/jwt"
	golangjwt "github.com/golang-jwt/jwt/v5"
	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
	jwxjwt "github.com/lestrrat-go/jwx/v4/jwt"
)

type githubToken struct {
	Error     string          `json:"error"`
	Token     string          `json:"token"`
	Issuer    string          `json:"issuer"`
	Audience  string          `json:"audience"`
	Kid       string          `json:"kid"`
	JWKS      json.RawMessage `json:"jwks"`
	PublicPEM string          `json:"public_pem"`
}

type keyset struct {
	Provider   string          `json:"provider"`
	JWKS       json.RawMessage `json:"jwks"`
	Algorithms []*string       `json:"algorithms"`
}

func attempt(action func() error) map[string]any {
	if err := action(); err != nil {
		return map[string]any{"ok": false, "error": message(err)}
	}
	return map[string]any{"ok": true}
}

type keyEntry struct {
	Secret     string            `json:"secret"`
	PrivatePEM string            `json:"private_pem"`
	PublicPEM  string            `json:"public_pem"`
	PrivateJWK map[string]string `json:"private_jwk"`
	PublicJWK  map[string]string `json:"public_jwk"`
}

type input struct {
	Algorithms      []string            `json:"algorithms"`
	KeyForAlgorithm map[string]string   `json:"key_for_algorithm"`
	Keys            map[string]keyEntry `json:"keys"`
	Payloads        []map[string]any    `json:"payloads"`
}

type item struct {
	ID    string `json:"id"`
	Alg   string `json:"alg"`
	Token string `json:"token"`
}

type result struct {
	OK          bool   `json:"ok"`
	Unsupported bool   `json:"unsupported,omitempty"`
	Error       string `json:"error,omitempty"`
}

type library struct {
	name       string
	module     string
	algorithms []string
	sign       func(alg string, payload map[string]any) (string, error)
	verify     func(alg, token string) error
	loadSet    func(jwks []byte) error
	loadKey    func(jwk []byte) error
	github     func(github githubToken) error
}

var all = []string{"HS256", "RS256", "PS256", "ES256", "ES384", "ES512", "EdDSA", "Ed25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}
var mldsaParameters = map[string]mldsa.Parameters{"mldsa44": mldsa.MLDSA44(), "mldsa65": mldsa.MLDSA65(), "mldsa87": mldsa.MLDSA87()}
var signingKeys = map[string]any{}
var verificationKeys = map[string]any{}

func jwxAlgorithm(alg string) (jwa.SignatureAlgorithm, error) {
	algorithm, ok := jwa.LookupSignatureAlgorithm(alg)
	if !ok {
		return algorithm, fmt.Errorf("unsupported algorithm %s", alg)
	}
	return algorithm, nil
}

var libraries = []library{
	{
		name:       "golang-jwt",
		module:     "github.com/golang-jwt/jwt/v5",
		algorithms: []string{"HS256", "RS256", "PS256", "ES256", "ES384", "ES512", "EdDSA"},
		sign: func(alg string, payload map[string]any) (string, error) {
			return golangjwt.NewWithClaims(golangjwt.GetSigningMethod(alg), golangjwt.MapClaims(payload)).SignedString(signingKeys[alg])
		},
		verify: func(alg, token string) error {
			_, err := golangjwt.Parse(token, func(*golangjwt.Token) (any, error) { return verificationKeys[alg], nil }, golangjwt.WithValidMethods([]string{alg}))
			return err
		},
		github: func(github githubToken) error {
			key, err := golangjwt.ParseRSAPublicKeyFromPEM([]byte(github.PublicPEM))
			if err != nil {
				return err
			}
			_, err = golangjwt.Parse(github.Token, func(*golangjwt.Token) (any, error) { return key, nil },
				golangjwt.WithValidMethods([]string{"RS256"}), golangjwt.WithIssuer(github.Issuer),
				golangjwt.WithAudience(github.Audience), golangjwt.WithExpirationRequired())
			return err
		},
	},
	{
		name:       "go-jose",
		module:     "github.com/go-jose/go-jose/v4",
		algorithms: []string{"HS256", "RS256", "PS256", "ES256", "ES384", "ES512", "EdDSA", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"},
		sign: func(alg string, payload map[string]any) (string, error) {
			signer, err := gojose.NewSigner(gojose.SigningKey{Algorithm: gojose.SignatureAlgorithm(alg), Key: signingKeys[alg]}, (&gojose.SignerOptions{}).WithType("JWT"))
			if err != nil {
				return "", err
			}
			body, err := json.Marshal(payload)
			if err != nil {
				return "", err
			}
			signed, err := signer.Sign(body)
			if err != nil {
				return "", err
			}
			return signed.CompactSerialize()
		},
		verify: func(alg, token string) error {
			parsed, err := gojose.ParseSigned(token, []gojose.SignatureAlgorithm{gojose.SignatureAlgorithm(alg)})
			if err != nil {
				return err
			}
			_, err = parsed.Verify(verificationKeys[alg])
			return err
		},
		loadSet: func(jwks []byte) error {
			var set gojose.JSONWebKeySet
			return json.Unmarshal(jwks, &set)
		},
		loadKey: func(jwk []byte) error {
			var key gojose.JSONWebKey
			if err := key.UnmarshalJSON(jwk); err != nil {
				return err
			}
			if !key.Valid() {
				return fmt.Errorf("go-jose reports the key as not valid")
			}
			return nil
		},
		github: func(github githubToken) error {
			var set gojose.JSONWebKeySet
			if err := json.Unmarshal(github.JWKS, &set); err != nil {
				return err
			}
			keys := set.Key(github.Kid)
			if len(keys) == 0 {
				return fmt.Errorf("no key %s in the JWKS", github.Kid)
			}
			parsed, err := gojosejwt.ParseSigned(github.Token, []gojose.SignatureAlgorithm{gojose.RS256})
			if err != nil {
				return err
			}
			var claims gojosejwt.Claims
			if err := parsed.Claims(keys[0].Key, &claims); err != nil {
				return err
			}
			return claims.Validate(gojosejwt.Expected{Issuer: github.Issuer, AnyAudience: gojosejwt.Audience{github.Audience}, Time: time.Now()})
		},
	},
	{
		name:       "jwx",
		module:     "github.com/lestrrat-go/jwx/v4",
		algorithms: all,
		sign: func(alg string, payload map[string]any) (string, error) {
			algorithm, err := jwxAlgorithm(alg)
			if err != nil {
				return "", err
			}
			body, err := json.Marshal(payload)
			if err != nil {
				return "", err
			}
			signed, err := jws.Sign(body, jws.WithKey(algorithm, signingKeys[alg]))
			return string(signed), err
		},
		verify: func(alg, token string) error {
			algorithm, err := jwxAlgorithm(alg)
			if err != nil {
				return err
			}
			_, err = jws.Verify([]byte(token), jws.WithKey(algorithm, verificationKeys[alg]))
			return err
		},
		loadSet: func(jwks []byte) error {
			_, err := jwk.Parse(jwks)
			return err
		},
		loadKey: func(key []byte) error {
			_, err := jwk.ParseKey(key)
			return err
		},
		github: func(github githubToken) error {
			set, err := jwk.Parse(github.JWKS)
			if err != nil {
				return err
			}
			_, err = jwxjwt.Parse([]byte(github.Token), jwxjwt.WithKeySet(set), jwxjwt.WithIssuer(github.Issuer), jwxjwt.WithAudience(github.Audience))
			return err
		},
	},
}

func message(err error) string {
	text := fmt.Sprintf("%T: %v", err, err)
	if len(text) > 200 {
		return text[:200]
	}
	return text
}

func readJSON(path string, target any) {
	data, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	if err := json.Unmarshal(data, target); err != nil {
		panic(err)
	}
}

func mldsaKeys(params mldsa.Parameters, entry keyEntry) (any, any, error) {
	seed, err := base64.RawURLEncoding.DecodeString(entry.PrivateJWK["priv"])
	if err != nil {
		return nil, nil, err
	}
	encoded, err := base64.RawURLEncoding.DecodeString(entry.PublicJWK["pub"])
	if err != nil {
		return nil, nil, err
	}
	private, err := mldsa.NewPrivateKey(params, seed)
	if err != nil {
		return nil, nil, err
	}
	public, err := mldsa.NewPublicKey(params, encoded)
	if err != nil {
		return nil, nil, err
	}
	if !public.Equal(private.PublicKey()) {
		return nil, nil, fmt.Errorf("ML-DSA public key does not match the seed")
	}
	return private, public, nil
}

func loadKeys(in input) {
	for alg, name := range in.KeyForAlgorithm {
		entry := in.Keys[name]
		var private, public any
		var err error
		switch name {
		case "hmac":
			private, public = []byte(entry.Secret), []byte(entry.Secret)
		case "rsa":
			if private, err = golangjwt.ParseRSAPrivateKeyFromPEM([]byte(entry.PrivatePEM)); err == nil {
				public, err = golangjwt.ParseRSAPublicKeyFromPEM([]byte(entry.PublicPEM))
			}
		case "ed25519":
			if private, err = golangjwt.ParseEdPrivateKeyFromPEM([]byte(entry.PrivatePEM)); err == nil {
				public, err = golangjwt.ParseEdPublicKeyFromPEM([]byte(entry.PublicPEM))
			}
		case "mldsa44", "mldsa65", "mldsa87":
			private, public, err = mldsaKeys(mldsaParameters[name], entry)
		default:
			if private, err = golangjwt.ParseECPrivateKeyFromPEM([]byte(entry.PrivatePEM)); err == nil {
				public, err = golangjwt.ParseECPublicKeyFromPEM([]byte(entry.PublicPEM))
			}
		}
		if err != nil {
			panic(err)
		}
		signingKeys[alg], verificationKeys[alg] = private, public
	}
}

func main() {
	mode, work := os.Args[1], os.Args[2]
	var in input
	readJSON(filepath.Join(work, "input.json"), &in)
	loadKeys(in)

	versions := map[string]string{}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, dep := range info.Deps {
			versions[dep.Path] = dep.Version
		}
	}

	var entries []map[string]any
	for _, lib := range libraries {
		entry := map[string]any{"name": lib.name, "version": versions[lib.module]}
		switch mode {
		case "produce":
			tokens := map[string][]string{}
			errors := map[string]string{}
			unsupported := []string{}
			for _, alg := range in.Algorithms {
				if !slices.Contains(lib.algorithms, alg) {
					unsupported = append(unsupported, alg)
					continue
				}
				var list []string
				for _, payload := range in.Payloads {
					token, err := lib.sign(alg, payload)
					if err != nil {
						errors[alg] = message(err)
						list = nil
						break
					}
					list = append(list, token)
				}
				if list != nil {
					tokens[alg] = list
				}
			}
			entry["tokens"], entry["errors"], entry["unsupported"] = tokens, errors, unsupported
		case "verify":
			var verify struct {
				Tokens []item `json:"tokens"`
			}
			readJSON(filepath.Join(work, "verify.json"), &verify)
			results := map[string]result{}
			for _, it := range verify.Tokens {
				switch {
				case !slices.Contains(lib.algorithms, it.Alg):
					results[it.ID] = result{Unsupported: true}
				default:
					if err := lib.verify(it.Alg, it.Token); err != nil {
						results[it.ID] = result{Error: message(err)}
					} else {
						results[it.ID] = result{OK: true}
					}
				}
			}
			entry["results"] = results
		case "keys":
			var github githubToken
			readJSON(filepath.Join(work, "github-token.json"), &github)
			var keysets struct {
				Providers []keyset `json:"providers"`
			}
			readJSON(filepath.Join(work, "keysets.json"), &keysets)
			if github.Error != "" {
				entry["github"] = map[string]any{"ok": false, "error": github.Error}
			} else {
				entry["github"] = attempt(func() error { return lib.github(github) })
			}
			if lib.loadSet == nil {
				entry["jwks_unsupported"] = true
				break
			}
			sets := map[string]any{}
			for _, provider := range keysets.Providers {
				var raw struct {
					Keys []json.RawMessage `json:"keys"`
				}
				keys := []map[string]any{}
				if err := json.Unmarshal(provider.JWKS, &raw); err == nil {
					for _, key := range raw.Keys {
						keys = append(keys, attempt(func() error { return lib.loadKey(key) }))
					}
				}
				loaded := attempt(func() error { return lib.loadSet(provider.JWKS) })
				loaded["keys"] = keys
				sets[provider.Provider] = loaded
			}
			entry["jwks"] = sets
		default:
			panic("unknown mode " + mode)
		}
		entries = append(entries, entry)
	}

	directory := filepath.Join(work, map[string]string{"produce": "produced", "verify": "verified", "keys": "loaded"}[mode])
	if err := os.MkdirAll(directory, 0o755); err != nil {
		panic(err)
	}
	data, err := json.MarshalIndent(map[string]any{"language": "go", "libraries": entries}, "", "  ")
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "go.json"), data, 0o644); err != nil {
		panic(err)
	}
}
