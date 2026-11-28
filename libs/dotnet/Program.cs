using System.IdentityModel.Tokens.Jwt;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

var mode = args[0];
var work = args[1];
var input = JsonNode.Parse(File.ReadAllText(Path.Combine(work, "input.json")));
var keys = input["keys"];
var keyForAlgorithm = input["key_for_algorithm"];
string Family(string alg) => (string)keyForAlgorithm[alg];

var hmac = Encoding.UTF8.GetBytes((string)keys["hmac"]["secret"]);
var rsaPrivate = RSA.Create();
rsaPrivate.ImportFromPem((string)keys["rsa"]["private_pem"]);
var rsaPublic = RSA.Create();
rsaPublic.ImportFromPem((string)keys["rsa"]["public_pem"]);
var ecPrivate = new Dictionary<string, ECDsa>();
var ecPublic = new Dictionary<string, ECDsa>();
foreach (var name in new[] { "p256", "p384", "p521" })
{
    ecPrivate[name] = ECDsa.Create();
    ecPrivate[name].ImportFromPem((string)keys[name]["private_pem"]);
    ecPublic[name] = ECDsa.Create();
    ecPublic[name].ImportFromPem((string)keys[name]["public_pem"]);
}
var mlDsaPrivate = new Dictionary<string, MLDsa>();
var mlDsaPublic = new Dictionary<string, MLDsa>();
foreach (var name in new[] { "mldsa44", "mldsa65", "mldsa87" })
{
    mlDsaPrivate[name] = MLDsa.ImportFromPem((string)keys[name]["private_pem"]);
    mlDsaPublic[name] = MLDsa.ImportFromPem((string)keys[name]["public_pem"]);
}

var classicAlgorithms = new[] { "HS256", "RS256", "PS256", "ES256", "ES384", "ES512" };
var identityAlgorithms = classicAlgorithms.Concat(new[] { "ML-DSA-44", "ML-DSA-65", "ML-DSA-87" }).ToArray();

SecurityKey IdentityKey(string alg, bool signing) => Family(alg) switch
{
    "hmac" => new SymmetricSecurityKey(hmac),
    "rsa" => new RsaSecurityKey(signing ? rsaPrivate : rsaPublic),
    var name when name.StartsWith("mldsa") => new MlDsaSecurityKey(signing ? mlDsaPrivate[name] : mlDsaPublic[name]),
    var name => new ECDsaSecurityKey(signing ? ecPrivate[name] : ecPublic[name]),
};

object Clr(JsonNode node) => node switch
{
    JsonValue value when value.GetValueKind() == JsonValueKind.Number => value.GetValue<long>(),
    JsonValue value when value.GetValueKind() == JsonValueKind.String => value.GetValue<string>(),
    _ => node.ToJsonString(),
};

Dictionary<string, object> Claims(JsonNode payload) =>
    payload.AsObject().ToDictionary(pair => pair.Key, pair => Clr(pair.Value));

SecurityTokenDescriptor Descriptor(string alg, JsonNode payload) => new()
{
    Claims = Claims(payload),
    SigningCredentials = new SigningCredentials(IdentityKey(alg, true), alg),
};

TokenValidationParameters Validation(string alg) => new()
{
    IssuerSigningKey = IdentityKey(alg, false),
    ValidAlgorithms = new[] { alg },
    ValidateIssuer = false,
    ValidateAudience = false,
    ValidateLifetime = false,
};

object JoseKey(string alg, bool signing) => Family(alg) switch
{
    "hmac" => hmac,
    "rsa" => signing ? rsaPrivate : rsaPublic,
    var name => signing ? ecPrivate[name] : ecPublic[name],
};

Jose.JwsAlgorithm JoseAlgorithm(string alg) => Enum.Parse<Jose.JwsAlgorithm>(alg);

string Version(Type type)
{
    var version = type.Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
        ?? type.Assembly.GetName().Version?.ToString()
        ?? "unknown";
    return version.Split('+')[0];
}

async Task<JsonObject> Attempt(Func<Task> action)
{
    try
    {
        await action();
        return new JsonObject { ["ok"] = true };
    }
    catch (Exception error)
    {
        return new JsonObject { ["ok"] = false, ["error"] = Message(error) };
    }
}

string Message(Exception error)
{
    var text = $"{error.GetType().Name}: {error.Message}";
    return text.Length > 200 ? text[..200] : text;
}

IList<SecurityKey> SigningKeys(string jwks)
{
    var keys = new JsonWebKeySet(jwks).GetSigningKeys();
    if (keys.Count == 0) throw new Exception("IdentityModel found no signing keys in the set");
    return keys;
}

void IdentityJwk(string jwk)
{
    if (new JsonWebKeySet($"{{\"keys\":[{jwk}]}}").GetSigningKeys().Count == 0)
        throw new Exception("IdentityModel cannot use the key for signatures");
}

TokenValidationParameters GithubValidation(JsonNode github) => new()
{
    IssuerSigningKeys = SigningKeys(github["jwks"].ToJsonString()),
    ValidAlgorithms = new[] { "RS256" },
    ValidIssuer = (string)github["issuer"],
    ValidAudience = (string)github["audience"],
};

void JoseKeyFromJwk(string json)
{
    var jwk = Jose.Jwk.FromJson(json, Jose.JWT.DefaultSettings.JsonMapper);
    if (jwk.Kty == "RSA") jwk.RsaKey();
    else if (jwk.Kty == "EC") jwk.ECDsaKey();
    else throw new Exception($"jose-jwt has no public key type for kty {jwk.Kty}");
}

void JoseGithub(JsonNode github)
{
    var set = Jose.JwkSet.FromJson(github["jwks"].ToJsonString(), Jose.JWT.DefaultSettings.JsonMapper);
    var jwk = set.Keys.First(key => key.KeyId == (string)github["kid"]);
    Jose.JWT.Decode((string)github["token"], jwk.RsaKey(), Jose.JwsAlgorithm.RS256);
}

JWT.Algorithms.IJwtAlgorithm DotnetJwtAlgorithm(string alg, bool signing) => alg switch
{
    "HS256" => new JWT.Algorithms.HMACSHA256Algorithm(),
    "RS256" => signing ? new JWT.Algorithms.RS256Algorithm(rsaPublic, rsaPrivate) : new JWT.Algorithms.RS256Algorithm(rsaPublic),
    "ES256" => signing ? new JWT.Algorithms.ES256Algorithm(ecPublic["p256"], ecPrivate["p256"]) : new JWT.Algorithms.ES256Algorithm(ecPublic["p256"]),
    "ES384" => signing ? new JWT.Algorithms.ES384Algorithm(ecPublic["p384"], ecPrivate["p384"]) : new JWT.Algorithms.ES384Algorithm(ecPublic["p384"]),
    "ES512" => signing ? new JWT.Algorithms.ES512Algorithm(ecPublic["p521"], ecPrivate["p521"]) : new JWT.Algorithms.ES512Algorithm(ecPublic["p521"]),
    _ => throw new NotSupportedException($"Unsupported algorithm {alg}"),
};

JWT.Builder.JwtBuilder DotnetJwtBuilder(string alg, bool signing)
{
    var builder = JWT.Builder.JwtBuilder.Create().WithAlgorithm(DotnetJwtAlgorithm(alg, signing));
    return alg == "HS256" ? builder.WithSecret(hmac) : builder;
}

void DotnetJwtGithub(JsonNode github)
{
    var key = RSA.Create();
    key.ImportFromPem((string)github["public_pem"]);
    JWT.Builder.JwtBuilder.Create().WithAlgorithm(new JWT.Algorithms.RS256Algorithm(key)).MustVerifySignature().Decode((string)github["token"]);
}

var libraries = new List<(string Name, string Version, string[] Algorithms, Func<string, JsonNode, string> Sign, Func<string, string, Task> Verify, Action<string> LoadSet, Action<string> LoadKey, Func<JsonNode, Task> Github)>
{
    (
        "Microsoft.IdentityModel.JsonWebTokens",
        Version(typeof(JsonWebTokenHandler)),
        identityAlgorithms,
        (alg, payload) => new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false }.CreateToken(Descriptor(alg, payload)),
        async (alg, token) =>
        {
            var result = await new JsonWebTokenHandler().ValidateTokenAsync(token, Validation(alg));
            if (!result.IsValid) throw result.Exception ?? new Exception("Token is not valid");
        },
        jwks => SigningKeys(jwks),
        IdentityJwk,
        async github =>
        {
            var result = await new JsonWebTokenHandler().ValidateTokenAsync((string)github["token"], GithubValidation(github));
            if (!result.IsValid) throw result.Exception ?? new Exception("Token is not valid");
        }
    ),
    (
        "System.IdentityModel.Tokens.Jwt",
        Version(typeof(JwtSecurityTokenHandler)),
        identityAlgorithms,
        (alg, payload) => new JwtSecurityTokenHandler { SetDefaultTimesOnTokenCreation = false }.CreateEncodedJwt(Descriptor(alg, payload)),
        (alg, token) =>
        {
            new JwtSecurityTokenHandler().ValidateToken(token, Validation(alg), out _);
            return Task.CompletedTask;
        },
        jwks => SigningKeys(jwks),
        IdentityJwk,
        github =>
        {
            new JwtSecurityTokenHandler().ValidateToken((string)github["token"], GithubValidation(github), out _);
            return Task.CompletedTask;
        }
    ),
    (
        "jose-jwt",
        Version(typeof(Jose.JWT)),
        classicAlgorithms,
        (alg, payload) => Jose.JWT.Encode(payload.ToJsonString(), JoseKey(alg, true), JoseAlgorithm(alg), new Dictionary<string, object> { ["typ"] = "JWT" }),
        (alg, token) =>
        {
            Jose.JWT.Decode(token, JoseKey(alg, false), JoseAlgorithm(alg));
            return Task.CompletedTask;
        },
        jwks => Jose.JwkSet.FromJson(jwks, Jose.JWT.DefaultSettings.JsonMapper),
        JoseKeyFromJwk,
        github =>
        {
            JoseGithub(github);
            return Task.CompletedTask;
        }
    ),
    (
        "JWT",
        Version(typeof(JWT.Builder.JwtBuilder)),
        new[] { "HS256", "RS256", "ES256", "ES384", "ES512" },
        (alg, payload) =>
        {
            var builder = DotnetJwtBuilder(alg, true);
            foreach (var claim in Claims(payload)) builder.AddClaim(claim.Key, claim.Value);
            return builder.Encode();
        },
        (alg, token) =>
        {
            DotnetJwtBuilder(alg, false).MustVerifySignature().Decode(token);
            return Task.CompletedTask;
        },
        null,
        null,
        github =>
        {
            DotnetJwtGithub(github);
            return Task.CompletedTask;
        }
    ),
};

var entries = new JsonArray();
foreach (var library in libraries)
{
    var entry = new JsonObject { ["name"] = library.Name, ["version"] = library.Version };
    if (mode == "produce")
    {
        var tokens = new JsonObject();
        var errors = new JsonObject();
        var unsupported = new JsonArray();
        foreach (var algNode in input["algorithms"].AsArray())
        {
            var alg = (string)algNode;
            if (!library.Algorithms.Contains(alg))
            {
                unsupported.Add(alg);
                continue;
            }
            try
            {
                var list = new JsonArray();
                foreach (var payload in input["payloads"].AsArray()) list.Add(library.Sign(alg, payload));
                tokens[alg] = list;
            }
            catch (Exception error)
            {
                errors[alg] = Message(error);
            }
        }
        entry["tokens"] = tokens;
        entry["errors"] = errors;
        entry["unsupported"] = unsupported;
    }
    else if (mode == "verify")
    {
        var verify = JsonNode.Parse(File.ReadAllText(Path.Combine(work, "verify.json")));
        var results = new JsonObject();
        foreach (var item in verify["tokens"].AsArray())
        {
            var id = (string)item["id"];
            var alg = (string)item["alg"];
            if (!library.Algorithms.Contains(alg))
            {
                results[id] = new JsonObject { ["ok"] = false, ["unsupported"] = true };
                continue;
            }
            try
            {
                await library.Verify(alg, (string)item["token"]);
                results[id] = new JsonObject { ["ok"] = true };
            }
            catch (Exception error)
            {
                results[id] = new JsonObject { ["ok"] = false, ["error"] = Message(error) };
            }
        }
        entry["results"] = results;
    }
    else if (mode == "keys")
    {
        var github = JsonNode.Parse(File.ReadAllText(Path.Combine(work, "github-token.json")));
        var keysets = JsonNode.Parse(File.ReadAllText(Path.Combine(work, "keysets.json")));
        entry["github"] = github["error"] != null
            ? new JsonObject { ["ok"] = false, ["error"] = (string)github["error"] }
            : await Attempt(() => library.Github(github));
        if (library.LoadKey == null)
        {
            entry["jwks_unsupported"] = true;
            entries.Add(entry);
            continue;
        }
        var sets = new JsonObject();
        foreach (var provider in keysets["providers"].AsArray())
        {
            var jwks = provider["jwks"];
            var keyResults = new JsonArray();
            foreach (var key in jwks["keys"].AsArray())
            {
                var json = key.ToJsonString();
                keyResults.Add(await Attempt(() => { library.LoadKey(json); return Task.CompletedTask; }));
            }
            var loaded = library.LoadSet == null
                ? new JsonObject { ["ok"] = false, ["unsupported"] = true }
                : await Attempt(() => { library.LoadSet(jwks.ToJsonString()); return Task.CompletedTask; });
            loaded["keys"] = keyResults;
            sets[(string)provider["provider"]] = loaded;
        }
        entry["jwks"] = sets;
    }
    else
    {
        throw new ArgumentException($"Unknown mode {mode}");
    }
    entries.Add(entry);
}

var directory = Path.Combine(work, mode switch { "produce" => "produced", "verify" => "verified", _ => "loaded" });
Directory.CreateDirectory(directory);
var output = new JsonObject { ["language"] = "dotnet", ["libraries"] = entries };
File.WriteAllText(Path.Combine(directory, "dotnet.json"), output.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
