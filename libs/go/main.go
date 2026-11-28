package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"

	gojose "github.com/go-jose/go-jose/v4"
	golangjwt "github.com/golang-jwt/jwt/v5"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jws"
)

type input struct {
	Algorithms []string         `json:"algorithms"`
	Payloads   []map[string]any `json:"payloads"`
	Keys       struct {
		HS256      string `json:"hs256"`
		RSAPrivate string `json:"rsa_private"`
		RSAPublic  string `json:"rsa_public"`
		ECPrivate  string `json:"ec_private"`
		ECPublic   string `json:"ec_public"`
	} `json:"keys"`
}

type item struct {
	ID    string `json:"id"`
	Alg   string `json:"alg"`
	Token string `json:"token"`
}

type result struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

type library struct {
	name   string
	module string
	sign   func(alg string, payload map[string]any) (string, error)
	verify func(alg, token string) error
}

var signingKeys = map[string]any{}
var verificationKeys = map[string]any{}

func jwxAlgorithm(alg string) jwa.SignatureAlgorithm {
	switch alg {
	case "HS256":
		return jwa.HS256()
	case "RS256":
		return jwa.RS256()
	default:
		return jwa.ES256()
	}
}

var libraries = []library{
	{
		name:   "golang-jwt",
		module: "github.com/golang-jwt/jwt/v5",
		sign: func(alg string, payload map[string]any) (string, error) {
			return golangjwt.NewWithClaims(golangjwt.GetSigningMethod(alg), golangjwt.MapClaims(payload)).SignedString(signingKeys[alg])
		},
		verify: func(alg, token string) error {
			_, err := golangjwt.Parse(token, func(*golangjwt.Token) (any, error) { return verificationKeys[alg], nil }, golangjwt.WithValidMethods([]string{alg}))
			return err
		},
	},
	{
		name:   "go-jose",
		module: "github.com/go-jose/go-jose/v4",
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
		name:   "jwx",
		module: "github.com/lestrrat-go/jwx/v3",
		sign: func(alg string, payload map[string]any) (string, error) {
			body, err := json.Marshal(payload)
			if err != nil {
				return "", err
			}
			signed, err := jws.Sign(body, jws.WithKey(jwxAlgorithm(alg), signingKeys[alg]))
			return string(signed), err
		},
		verify: func(alg, token string) error {
			_, err := jws.Verify([]byte(token), jws.WithKey(jwxAlgorithm(alg), verificationKeys[alg]))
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

func main() {
	mode, work := os.Args[1], os.Args[2]
	var in input
	readJSON(filepath.Join(work, "input.json"), &in)

	rsaPrivate, err := golangjwt.ParseRSAPrivateKeyFromPEM([]byte(in.Keys.RSAPrivate))
	if err != nil {
		panic(err)
	}
	rsaPublic, err := golangjwt.ParseRSAPublicKeyFromPEM([]byte(in.Keys.RSAPublic))
	if err != nil {
		panic(err)
	}
	ecPrivate, err := golangjwt.ParseECPrivateKeyFromPEM([]byte(in.Keys.ECPrivate))
	if err != nil {
		panic(err)
	}
	ecPublic, err := golangjwt.ParseECPublicKeyFromPEM([]byte(in.Keys.ECPublic))
	if err != nil {
		panic(err)
	}
	signingKeys = map[string]any{"HS256": []byte(in.Keys.HS256), "RS256": rsaPrivate, "ES256": ecPrivate}
	verificationKeys = map[string]any{"HS256": []byte(in.Keys.HS256), "RS256": rsaPublic, "ES256": ecPublic}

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
			for _, alg := range in.Algorithms {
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
			entry["tokens"] = tokens
			entry["errors"] = errors
		case "verify":
			var verify struct {
				Tokens []item `json:"tokens"`
			}
			readJSON(filepath.Join(work, "verify.json"), &verify)
			results := map[string]result{}
			for _, it := range verify.Tokens {
				if err := lib.verify(it.Alg, it.Token); err != nil {
					results[it.ID] = result{OK: false, Error: message(err)}
				} else {
					results[it.ID] = result{OK: true}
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
