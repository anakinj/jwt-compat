import Foundation
import JWTKit

struct Payload: JWTPayload {
    var sub: SubjectClaim?
    var iat: IssuedAtClaim?
    var exp: ExpirationClaim?
    var n: Int?
    var data: String?
    var `case`: String?
    var attempt: Int?

    func verify(using _: some JWTAlgorithm) async throws {
        try exp?.verifyNotExpired()
    }
}

struct GitHubPayload: JWTPayload {
    var iss: IssuerClaim
    var aud: AudienceClaim
    var exp: ExpirationClaim

    func verify(using _: some JWTAlgorithm) async throws {
        try exp.verifyNotExpired()
    }
}

struct RunnerError: Error, CustomStringConvertible {
    let description: String
}

func base64URLDecode(_ value: String) throws -> Data {
    var base64 = value.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    base64 += String(repeating: "=", count: (4 - base64.count % 4) % 4)
    guard let data = Data(base64Encoded: base64) else { throw RunnerError(description: "Invalid base64url") }
    return data
}

func readJSON(_ url: URL) throws -> [String: Any] {
    try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any] ?? [:]
}

func message(_ error: Error) -> String {
    String("\(type(of: error)): \(error)".prefix(200))
}

func attempt(_ action: () async throws -> Void) async -> [String: Any] {
    do {
        try await action()
        return ["ok": true]
    } catch {
        return ["ok": false, "error": message(error)]
    }
}

struct Keys {
    let input: [String: Any]

    func entry(_ alg: String) throws -> [String: Any] {
        guard let name = (input["key_for_algorithm"] as? [String: String])?[alg],
              let entry = (input["keys"] as? [String: Any])?[name] as? [String: Any]
        else { throw RunnerError(description: "No key for \(alg)") }
        return entry
    }

    func pem(_ alg: String, signing: Bool) throws -> String {
        try entry(alg)[signing ? "private_pem" : "public_pem"] as? String ?? ""
    }

    func jwkField(_ alg: String, signing: Bool, _ field: String) throws -> Data {
        let jwk = try entry(alg)[signing ? "private_jwk" : "public_jwk"] as? [String: Any] ?? [:]
        return try base64URLDecode(jwk[field] as? String ?? "")
    }

    func collection(_ alg: String, signing: Bool) async throws -> JWTKeyCollection {
        let keys = JWTKeyCollection()
        switch alg {
        case "HS256":
            await keys.add(hmac: HMACKey(from: try entry(alg)["secret"] as? String ?? ""), digestAlgorithm: .sha256)
        case "RS256":
            let key: any RSAKey = signing ? try Insecure.RSA.PrivateKey(pem: pem(alg, signing: true)) : try Insecure.RSA.PublicKey(pem: pem(alg, signing: false))
            await keys.add(rsa: key, digestAlgorithm: .sha256)
        case "PS256":
            let key: any RSAKey = signing ? try Insecure.RSA.PrivateKey(pem: pem(alg, signing: true)) : try Insecure.RSA.PublicKey(pem: pem(alg, signing: false))
            await keys.add(pss: key, digestAlgorithm: .sha256)
        case "ES256":
            if signing { await keys.add(ecdsa: try ES256PrivateKey(pem: pem(alg, signing: true))) } else { await keys.add(ecdsa: try ES256PublicKey(pem: pem(alg, signing: false))) }
        case "ES384":
            if signing { await keys.add(ecdsa: try ES384PrivateKey(pem: pem(alg, signing: true))) } else { await keys.add(ecdsa: try ES384PublicKey(pem: pem(alg, signing: false))) }
        case "ES512":
            if signing { await keys.add(ecdsa: try ES512PrivateKey(pem: pem(alg, signing: true))) } else { await keys.add(ecdsa: try ES512PublicKey(pem: pem(alg, signing: false))) }
        case "EdDSA":
            if signing { await keys.add(eddsa: try EdDSA.PrivateKey(pem: pem(alg, signing: true))) } else { await keys.add(eddsa: try EdDSA.PublicKey(pem: pem(alg, signing: false))) }
        case "ML-DSA-65":
            if signing {
                await keys.add(mldsa: try MLDSA65PrivateKey(seedRepresentation: jwkField(alg, signing: true, "priv")))
            } else {
                await keys.add(mldsa: try MLDSA65PublicKey(rawRepresentation: jwkField(alg, signing: false, "pub")))
            }
        case "ML-DSA-87":
            if signing {
                await keys.add(mldsa: try MLDSA87PrivateKey(seedRepresentation: jwkField(alg, signing: true, "priv")))
            } else {
                await keys.add(mldsa: try MLDSA87PublicKey(rawRepresentation: jwkField(alg, signing: false, "pub")))
            }
        default:
            throw RunnerError(description: "Unsupported algorithm \(alg)")
        }
        return keys
    }
}

func jwtKitVersion() -> String {
    guard let resolved = try? readJSON(URL(fileURLWithPath: "Package.resolved")),
          let pins = resolved["pins"] as? [[String: Any]],
          let pin = pins.first(where: { ($0["identity"] as? String) == "jwt-kit" }),
          let version = (pin["state"] as? [String: Any])?["version"] as? String
    else { return "unknown" }
    return version
}

@main
struct Runner {
    static func main() async throws {
        let arguments = CommandLine.arguments
        let mode = arguments[1]
        let work = URL(fileURLWithPath: arguments[2])
        let input = try readJSON(work.appendingPathComponent("input.json"))
        let keys = Keys(input: input)
        let supported = ["HS256", "RS256", "PS256", "ES256", "ES384", "ES512", "EdDSA", "ML-DSA-65", "ML-DSA-87"]
        var entry: [String: Any] = ["name": "jwt-kit", "version": jwtKitVersion()]

        switch mode {
        case "produce":
            var tokens: [String: Any] = [:]
            var errors: [String: Any] = [:]
            let algorithms = input["algorithms"] as? [String] ?? []
            for alg in algorithms where supported.contains(alg) {
                do {
                    let collection = try await keys.collection(alg, signing: true)
                    var list: [String] = []
                    let decoder = JSONDecoder()
                    decoder.dateDecodingStrategy = .secondsSince1970
                    for payload in input["payloads"] as? [[String: Any]] ?? [] {
                        let claims = try decoder.decode(Payload.self, from: JSONSerialization.data(withJSONObject: payload))
                        list.append(try await collection.sign(claims))
                    }
                    tokens[alg] = list
                } catch {
                    errors[alg] = message(error)
                }
            }
            entry["tokens"] = tokens
            entry["errors"] = errors
            entry["unsupported"] = algorithms.filter { !supported.contains($0) }
        case "verify":
            let verify = try readJSON(work.appendingPathComponent("verify.json"))
            var results: [String: Any] = [:]
            for item in verify["tokens"] as? [[String: Any]] ?? [] {
                let id = item["id"] as? String ?? ""
                let alg = item["alg"] as? String ?? ""
                guard supported.contains(alg) else {
                    results[id] = ["ok": false, "unsupported": true]
                    continue
                }
                results[id] = await attempt {
                    let collection = try await keys.collection(alg, signing: false)
                    _ = try await collection.verify(item["token"] as? String ?? "", as: Payload.self)
                }
            }
            entry["results"] = results
        case "keys":
            let github = try readJSON(work.appendingPathComponent("github-token.json"))
            if let error = github["error"] as? String {
                entry["github"] = ["ok": false, "error": error]
            } else {
                entry["github"] = await attempt {
                    let collection = JWTKeyCollection()
                    let jwks = try JSONSerialization.data(withJSONObject: github["jwks"] ?? [:])
                    try await collection.add(jwksJSON: String(decoding: jwks, as: UTF8.self))
                    let payload = try await collection.verify(github["token"] as? String ?? "", as: GitHubPayload.self)
                    guard payload.iss.value == github["issuer"] as? String else { throw RunnerError(description: "Unexpected issuer \(payload.iss.value)") }
                    try payload.aud.verifyIntendedAudience(includes: github["audience"] as? String ?? "")
                }
            }
            var sets: [String: Any] = [:]
            let keysets = try readJSON(work.appendingPathComponent("keysets.json"))
            for provider in keysets["providers"] as? [[String: Any]] ?? [] {
                let jwks = provider["jwks"] as? [String: Any] ?? [:]
                var loadedKeys: [[String: Any]] = []
                for key in jwks["keys"] as? [[String: Any]] ?? [] {
                    loadedKeys.append(await attempt {
                        let jwk = try JSONDecoder().decode(JWK.self, from: JSONSerialization.data(withJSONObject: key))
                        try await JWTKeyCollection().add(jwk: jwk)
                    })
                }
                var loaded = await attempt {
                    let data = try JSONSerialization.data(withJSONObject: jwks)
                    try await JWTKeyCollection().add(jwksJSON: String(decoding: data, as: UTF8.self))
                }
                loaded["keys"] = loadedKeys
                sets[provider["provider"] as? String ?? ""] = loaded
            }
            entry["jwks"] = sets
        default:
            throw RunnerError(description: "Unknown mode \(mode)")
        }

        let directory = work.appendingPathComponent(["produce": "produced", "verify": "verified"][mode] ?? "loaded")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let output: [String: Any] = ["language": "swift", "libraries": [entry]]
        try JSONSerialization.data(withJSONObject: output, options: [.prettyPrinted, .sortedKeys])
            .write(to: directory.appendingPathComponent("swift.json"))
    }
}
