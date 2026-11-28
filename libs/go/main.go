package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"

	gojose "github.com/go-jose/go-jose/v4"
	golangjwt "github.com/golang-jwt/jwt/v5"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jws"
)

type keyEntry struct {
	Secret     string `json:"secret"`
	PrivatePEM string `json:"private_pem"`
	PublicPEM  string `json:"public_pem"`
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
}

var all = []string{"HS256", "RS256", "PS256", "ES256", "ES384", "ES512", "EdDSA", "Ed25519"}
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
	},
	{
		name:       "go-jose",
		module:     "github.com/go-jose/go-jose/v4",
		algorithms: []string{"HS256", "RS256", "PS256", "ES256", "ES384", "ES512", "EdDSA"},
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
	},
	{
		name:       "jwx",
		module:     "github.com/lestrrat-go/jwx/v3",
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
		default:
			panic("unknown mode " + mode)
		}
		entries = append(entries, entry)
	}

	directory := filepath.Join(work, map[string]string{"produce": "produced", "verify": "verified"}[mode])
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
