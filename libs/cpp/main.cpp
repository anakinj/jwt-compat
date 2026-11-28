#include <jwt-cpp/jwt.h>

#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>

using value = picojson::value;
using object = picojson::object;
using array = picojson::array;
namespace fs = std::filesystem;

static value read_json(const fs::path& path) {
  std::ifstream file(path);
  std::stringstream buffer;
  buffer << file.rdbuf();
  value result;
  std::string error = picojson::parse(result, buffer.str());
  if (!error.empty()) throw std::runtime_error("Could not parse " + path.string() + ": " + error);
  return result;
}

static std::string message(const std::exception& error) { return std::string(error.what()).substr(0, 200); }

static value attempt(const std::function<void()>& action) {
  object result;
  try {
    action();
    result["ok"] = value(true);
  } catch (const std::exception& error) {
    result["ok"] = value(false);
    result["error"] = value(message(error));
  }
  return value(result);
}

struct Keys {
  value input;

  std::string family(const std::string& alg) const { return input.get("key_for_algorithm").get(alg).get<std::string>(); }
  std::string secret() const { return input.get("keys").get("hmac").get("secret").get<std::string>(); }
  std::string pem(const std::string& alg, bool signing) const {
    return input.get("keys").get(family(alg)).get(signing ? "private_pem" : "public_pem").get<std::string>();
  }
};

static std::string sign(const Keys& keys, const std::string& alg, const value& payload) {
  auto builder = jwt::create().set_type("JWT");
  for (const auto& [name, claim] : payload.get<object>()) builder.set_payload_claim(name, jwt::claim(claim));
  auto pem = alg == "HS256" ? std::string() : keys.pem(alg, true);
  if (alg == "HS256") return builder.sign(jwt::algorithm::hs256{keys.secret()});
  if (alg == "RS256") return builder.sign(jwt::algorithm::rs256{"", pem, "", ""});
  if (alg == "PS256") return builder.sign(jwt::algorithm::ps256{"", pem, "", ""});
  if (alg == "ES256") return builder.sign(jwt::algorithm::es256{"", pem, "", ""});
  if (alg == "ES384") return builder.sign(jwt::algorithm::es384{"", pem, "", ""});
  if (alg == "ES512") return builder.sign(jwt::algorithm::es512{"", pem, "", ""});
  if (alg == "EdDSA") return builder.sign(jwt::algorithm::ed25519{"", pem, "", ""});
  throw std::runtime_error("Unsupported algorithm " + alg);
}

static void verify(const Keys& keys, const std::string& alg, const std::string& token) {
  auto decoded = jwt::decode(token);
  auto verifier = jwt::verify();
  auto pem = alg == "HS256" ? std::string() : keys.pem(alg, false);
  if (alg == "HS256") verifier.allow_algorithm(jwt::algorithm::hs256{keys.secret()});
  else if (alg == "RS256") verifier.allow_algorithm(jwt::algorithm::rs256{pem});
  else if (alg == "PS256") verifier.allow_algorithm(jwt::algorithm::ps256{pem});
  else if (alg == "ES256") verifier.allow_algorithm(jwt::algorithm::es256{pem});
  else if (alg == "ES384") verifier.allow_algorithm(jwt::algorithm::es384{pem});
  else if (alg == "ES512") verifier.allow_algorithm(jwt::algorithm::es512{pem});
  else if (alg == "EdDSA") verifier.allow_algorithm(jwt::algorithm::ed25519{pem});
  else throw std::runtime_error("Unsupported algorithm " + alg);
  verifier.verify(decoded);
}

template <typename Jwk>
static std::string public_pem(const Jwk& jwk) {
  auto type = jwk.get_key_type();
  if (type == "RSA") {
    return jwt::helper::create_public_key_from_rsa_components(jwk.get_jwk_claim("n").as_string(),
                                                              jwk.get_jwk_claim("e").as_string());
  }
  if (type == "EC") {
    return jwt::helper::create_public_key_from_ec_components(jwk.get_curve(), jwk.get_jwk_claim("x").as_string(),
                                                             jwk.get_jwk_claim("y").as_string());
  }
  throw std::runtime_error("jwt-cpp has no public key conversion for kty " + type);
}

static void github(const value& token) {
  auto set = jwt::parse_jwks(token.get("jwks").serialize());
  auto pem = public_pem(set.get_jwk(token.get("kid").get<std::string>()));
  jwt::verify()
      .allow_algorithm(jwt::algorithm::rs256{pem})
      .with_issuer(token.get("issuer").get<std::string>())
      .with_audience(token.get("audience").get<std::string>())
      .verify(jwt::decode(token.get("token").get<std::string>()));
}

int main(int argc, char** argv) {
  if (argc < 3) {
    std::cerr << "Usage: jwt-interop <produce|verify|keys> <work>\n";
    return 1;
  }
  std::string mode = argv[1];
  fs::path work = argv[2];
  Keys keys{read_json(work / "input.json")};
  const array algorithms_supported = {value("HS256"), value("RS256"), value("PS256"), value("ES256"),
                                      value("ES384"), value("ES512"), value("EdDSA")};
  auto supported = [&](const std::string& alg) {
    for (const auto& item : algorithms_supported)
      if (item.get<std::string>() == alg) return true;
    return false;
  };

  object entry;
  entry["name"] = value("jwt-cpp");
  entry["version"] = value(std::string(JWT_CPP_VERSION));

  if (mode == "produce") {
    object tokens, errors;
    array unsupported;
    for (const auto& alg_value : keys.input.get("algorithms").get<array>()) {
      auto alg = alg_value.get<std::string>();
      if (!supported(alg)) {
        unsupported.push_back(alg_value);
        continue;
      }
      try {
        array list;
        for (const auto& payload : keys.input.get("payloads").get<array>()) list.push_back(value(sign(keys, alg, payload)));
        tokens[alg] = value(list);
      } catch (const std::exception& error) {
        errors[alg] = value(message(error));
      }
    }
    entry["tokens"] = value(tokens);
    entry["errors"] = value(errors);
    entry["unsupported"] = value(unsupported);
  } else if (mode == "verify") {
    object results;
    const auto verify_input = read_json(work / "verify.json");
    for (const auto& item : verify_input.get("tokens").get<array>()) {
      auto id = item.get("id").get<std::string>();
      auto alg = item.get("alg").get<std::string>();
      if (!supported(alg)) {
        object result;
        result["ok"] = value(false);
        result["unsupported"] = value(true);
        results[id] = value(result);
        continue;
      }
      results[id] = attempt([&] { verify(keys, alg, item.get("token").get<std::string>()); });
    }
    entry["results"] = value(results);
  } else if (mode == "keys") {
    auto token = read_json(work / "github-token.json");
    if (token.contains("error")) {
      object result;
      result["ok"] = value(false);
      result["error"] = token.get("error");
      entry["github"] = value(result);
    } else {
      entry["github"] = attempt([&] { github(token); });
    }
    object sets;
    const auto keysets = read_json(work / "keysets.json");
    for (const auto& provider : keysets.get("providers").get<array>()) {
      const auto& jwks = provider.get("jwks");
      array loaded_keys;
      for (const auto& key : jwks.get("keys").get<array>()) {
        loaded_keys.push_back(attempt([&] { public_pem(jwt::parse_jwk(key.serialize())); }));
      }
      auto loaded = attempt([&] { jwt::parse_jwks(jwks.serialize()); });
      loaded.get<object>()["keys"] = value(loaded_keys);
      sets[provider.get("provider").get<std::string>()] = loaded;
    }
    entry["jwks"] = value(sets);
  } else {
    std::cerr << "Unknown mode " << mode << "\n";
    return 1;
  }

  fs::path directory = work / (mode == "produce" ? "produced" : mode == "verify" ? "verified" : "loaded");
  fs::create_directories(directory);
  object output;
  output["language"] = value("cpp");
  output["libraries"] = value(array{value(entry)});
  std::ofstream(directory / "cpp.json") << value(output).serialize(true);
  return 0;
}
