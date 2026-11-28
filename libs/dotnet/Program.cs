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

var hmac = Encoding.UTF8.GetBytes((string)keys["hs256"]);
var rsaPrivate = RSA.Create();
rsaPrivate.ImportFromPem((string)keys["rsa_private"]);
var rsaPublic = RSA.Create();
rsaPublic.ImportFromPem((string)keys["rsa_public"]);
var ecPrivate = ECDsa.Create();
ecPrivate.ImportFromPem((string)keys["ec_private"]);
var ecPublic = ECDsa.Create();
ecPublic.ImportFromPem((string)keys["ec_public"]);

SecurityKey IdentityKey(string alg, bool signing) => alg switch
{
    "HS256" => new SymmetricSecurityKey(hmac),
    "RS256" => new RsaSecurityKey(signing ? rsaPrivate : rsaPublic),
    _ => new ECDsaSecurityKey(signing ? ecPrivate : ecPublic),
};

string IdentityAlgorithm(string alg) => alg switch
{
    "HS256" => SecurityAlgorithms.HmacSha256,
    "RS256" => SecurityAlgorithms.RsaSha256,
    _ => SecurityAlgorithms.EcdsaSha256,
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
    SigningCredentials = new SigningCredentials(IdentityKey(alg, true), IdentityAlgorithm(alg)),
};

TokenValidationParameters Validation(string alg) => new()
{
    IssuerSigningKey = IdentityKey(alg, false),
    ValidAlgorithms = new[] { IdentityAlgorithm(alg) },
    ValidateIssuer = false,
    ValidateAudience = false,
    ValidateLifetime = false,
};

object JoseKey(string alg, bool signing) => alg switch
{
    "HS256" => hmac,
    "RS256" => signing ? rsaPrivate : rsaPublic,
    _ => signing ? ecPrivate : ecPublic,
};

Jose.JwsAlgorithm JoseAlgorithm(string alg) => alg switch
{
    "HS256" => Jose.JwsAlgorithm.HS256,
    "RS256" => Jose.JwsAlgorithm.RS256,
    _ => Jose.JwsAlgorithm.ES256,
};

string Version(Type type)
{
    var version = type.Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
        ?? type.Assembly.GetName().Version?.ToString()
        ?? "unknown";
    return version.Split('+')[0];
}

string Message(Exception error)
{
    var text = $"{error.GetType().Name}: {error.Message}";
    return text.Length > 200 ? text[..200] : text;
}

var libraries = new List<(string Name, string Version, Func<string, JsonNode, string> Sign, Func<string, string, Task> Verify)>
{
    (
        "Microsoft.IdentityModel.JsonWebTokens",
        Version(typeof(JsonWebTokenHandler)),
        (alg, payload) => new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false }.CreateToken(Descriptor(alg, payload)),
        async (alg, token) =>
        {
            var result = await new JsonWebTokenHandler().ValidateTokenAsync(token, Validation(alg));
            if (!result.IsValid) throw result.Exception ?? new Exception("Token is not valid");
        }
    ),
    (
        "System.IdentityModel.Tokens.Jwt",
        Version(typeof(JwtSecurityTokenHandler)),
        (alg, payload) => new JwtSecurityTokenHandler { SetDefaultTimesOnTokenCreation = false }.CreateEncodedJwt(Descriptor(alg, payload)),
        (alg, token) =>
        {
            new JwtSecurityTokenHandler().ValidateToken(token, Validation(alg), out _);
            return Task.CompletedTask;
        }
    ),
    (
        "jose-jwt",
        Version(typeof(Jose.JWT)),
        (alg, payload) => Jose.JWT.Encode(payload.ToJsonString(), JoseKey(alg, true), JoseAlgorithm(alg), new Dictionary<string, object> { ["typ"] = "JWT" }),
        (alg, token) =>
        {
            Jose.JWT.Decode(token, JoseKey(alg, false), JoseAlgorithm(alg));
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
        foreach (var algNode in input["algorithms"].AsArray())
        {
            var alg = (string)algNode;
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
    }
    else if (mode == "verify")
    {
        var verify = JsonNode.Parse(File.ReadAllText(Path.Combine(work, "verify.json")));
        var results = new JsonObject();
        foreach (var item in verify["tokens"].AsArray())
        {
            var id = (string)item["id"];
            try
            {
                await library.Verify((string)item["alg"], (string)item["token"]);
                results[id] = new JsonObject { ["ok"] = true };
            }
            catch (Exception error)
            {
                results[id] = new JsonObject { ["ok"] = false, ["error"] = Message(error) };
            }
        }
        entry["results"] = results;
    }
    else
    {
        throw new ArgumentException($"Unknown mode {mode}");
    }
    entries.Add(entry);
}

var directory = Path.Combine(work, mode == "produce" ? "produced" : "verified");
Directory.CreateDirectory(directory);
var output = new JsonObject { ["language"] = "dotnet", ["libraries"] = entries };
File.WriteAllText(Path.Combine(directory, "dotnet.json"), output.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
