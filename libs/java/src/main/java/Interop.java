import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.Ed25519Signer;
import com.nimbusds.jose.crypto.Ed25519Verifier;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.MACVerifier;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.OctetKeyPair;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.proc.DefaultJWTClaimsVerifier;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import io.fusionauth.jwks.domain.JSONWebKey;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.ProtectedHeader;
import io.jsonwebtoken.security.Jwks;
import io.jsonwebtoken.security.SecureDigestAlgorithm;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import org.jose4j.jwa.AlgorithmConstraints;
import org.jose4j.jwk.JsonWebKey;
import org.jose4j.jwk.JsonWebKeySet;
import org.jose4j.jws.JsonWebSignature;
import org.jose4j.jwt.consumer.JwtConsumerBuilder;
import org.jose4j.keys.HmacKey;
import org.jose4j.keys.resolvers.JwksVerificationKeyResolver;

public class Interop {
  interface Signer {
    String sign(String alg, Map<String, Object> payload) throws Exception;
  }

  interface Verifier {
    void verify(String alg, String token) throws Exception;
  }

  interface Loader {
    void load(String json) throws Exception;
  }

  interface GithubVerifier {
    void verify(Map<String, Object> github) throws Exception;
  }

  record Library(String name, List<String> algorithms, Signer signer, Verifier verifier, Loader setLoader, Loader keyLoader, GithubVerifier github) {}

  static final List<String> ALL = List.of("HS256", "RS256", "PS256", "ES256", "ES384", "ES512", "EdDSA", "Ed25519");
  static final ObjectMapper MAPPER = new ObjectMapper();

  static byte[] hmac;
  static SecretKey hmacKey;
  static Map<String, String> keyForAlgorithm;
  static Map<String, Map<String, Object>> KEYS;
  static final Map<String, PrivateKey> PRIVATE_KEYS = new HashMap<>();
  static final Map<String, PublicKey> PUBLIC_KEYS = new HashMap<>();
  static final Map<String, OctetKeyPair> OKP_PRIVATE = new HashMap<>();
  static final Map<String, OctetKeyPair> OKP_PUBLIC = new HashMap<>();

  static byte[] der(String pem) {
    return Base64.getDecoder().decode(pem.replaceAll("-----[^-]+-----", "").replaceAll("\\s", ""));
  }

  static String family(String alg) {
    return keyForAlgorithm.get(alg);
  }

  static Key signingKey(String alg) {
    return family(alg).equals("hmac") ? hmacKey : PRIVATE_KEYS.get(family(alg));
  }

  static Key verificationKey(String alg) {
    return family(alg).equals("hmac") ? hmacKey : PUBLIC_KEYS.get(family(alg));
  }

  @SuppressWarnings({"unchecked", "rawtypes"})
  static String jjwtSign(String alg, Map<String, Object> payload) {
    SecureDigestAlgorithm algorithm = Jwts.SIG.get().forKey(alg);
    return Jwts.builder().header().type("JWT").and().claims(payload).signWith(signingKey(alg), algorithm).compact();
  }

  static void jjwtVerify(String alg, String token) {
    var key = verificationKey(alg);
    var parser = key instanceof SecretKey secret ? Jwts.parser().verifyWith(secret) : Jwts.parser().verifyWith((PublicKey) key);
    var jws = parser.build().parseSignedClaims(token);
    if (!alg.equals(jws.getHeader().getAlgorithm())) {
      throw new IllegalStateException("Unexpected algorithm " + jws.getHeader().getAlgorithm());
    }
  }

  static String nimbusSign(String alg, Map<String, Object> payload) throws Exception {
    var header = new JWSHeader.Builder(JWSAlgorithm.parse(alg)).type(JOSEObjectType.JWT).build();
    var jwt = new SignedJWT(header, JWTClaimsSet.parse(payload));
    JWSSigner signer = switch (family(alg)) {
      case "hmac" -> new MACSigner(hmac);
      case "rsa" -> new RSASSASigner(PRIVATE_KEYS.get("rsa"));
      case "ed25519" -> new Ed25519Signer(OKP_PRIVATE.get("ed25519"));
      default -> new ECDSASigner((ECPrivateKey) PRIVATE_KEYS.get(family(alg)));
    };
    jwt.sign(signer);
    return jwt.serialize();
  }

  static void nimbusVerify(String alg, String token) throws Exception {
    var jwt = SignedJWT.parse(token);
    if (!alg.equals(jwt.getHeader().getAlgorithm().getName())) {
      throw new IllegalStateException("Unexpected algorithm " + jwt.getHeader().getAlgorithm());
    }
    JWSVerifier verifier = switch (family(alg)) {
      case "hmac" -> new MACVerifier(hmac);
      case "rsa" -> new RSASSAVerifier((RSAPublicKey) PUBLIC_KEYS.get("rsa"));
      case "ed25519" -> new Ed25519Verifier(OKP_PUBLIC.get("ed25519"));
      default -> new ECDSAVerifier((ECPublicKey) PUBLIC_KEYS.get(family(alg)));
    };
    if (!jwt.verify(verifier)) {
      throw new IllegalStateException("Signature verification failed");
    }
  }

  static Algorithm auth0Algorithm(String alg) {
    var publicKey = PUBLIC_KEYS.get(family(alg));
    var privateKey = PRIVATE_KEYS.get(family(alg));
    return switch (alg) {
      case "HS256" -> Algorithm.HMAC256(hmac);
      case "RS256" -> Algorithm.RSA256((RSAPublicKey) publicKey, (RSAPrivateKey) privateKey);
      case "ES256" -> Algorithm.ECDSA256((ECPublicKey) publicKey, (ECPrivateKey) privateKey);
      case "ES384" -> Algorithm.ECDSA384((ECPublicKey) publicKey, (ECPrivateKey) privateKey);
      case "ES512" -> Algorithm.ECDSA512((ECPublicKey) publicKey, (ECPrivateKey) privateKey);
      default -> throw new IllegalArgumentException("Unsupported algorithm " + alg);
    };
  }

  static String json(Object value) throws Exception {
    return MAPPER.writeValueAsString(value);
  }

  static PublicKey githubKey(Map<String, Object> github) throws Exception {
    return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(der((String) github.get("public_pem"))));
  }

  static void jjwtGithub(Map<String, Object> github) throws Exception {
    var set = Jwks.setParser().build().parse(json(github.get("jwks")));
    Jwts.parser()
        .keyLocator(header -> set.getKeys().stream()
            .filter(key -> key.getId() != null && key.getId().equals(((ProtectedHeader) header).getKeyId()))
            .findFirst().orElseThrow().toKey())
        .requireIssuer((String) github.get("issuer"))
        .requireAudience((String) github.get("audience"))
        .build()
        .parseSignedClaims((String) github.get("token"));
  }

  static void nimbusGithub(Map<String, Object> github) throws Exception {
    var processor = new DefaultJWTProcessor<SecurityContext>();
    processor.setJWSKeySelector(new JWSVerificationKeySelector<>(JWSAlgorithm.RS256, new ImmutableJWKSet<>(JWKSet.parse(json(github.get("jwks"))))));
    processor.setJWTClaimsSetVerifier(new DefaultJWTClaimsVerifier<>(
        (String) github.get("audience"), new JWTClaimsSet.Builder().issuer((String) github.get("issuer")).build(), Set.of("exp")));
    processor.process((String) github.get("token"), null);
  }

  static void auth0Github(Map<String, Object> github) throws Exception {
    JWT.require(Algorithm.RSA256((RSAPublicKey) githubKey(github), null))
        .withIssuer((String) github.get("issuer"))
        .withAudience((String) github.get("audience"))
        .build()
        .verify((String) github.get("token"));
  }

  static String pem(String alg, boolean signing) {
    return (String) KEYS.get(family(alg)).get(signing ? "private_pem" : "public_pem");
  }

  static Key jose4jKey(String alg, boolean signing) {
    return family(alg).equals("hmac") ? new HmacKey(hmac) : (signing ? signingKey(alg) : verificationKey(alg));
  }

  static String jose4jSign(String alg, Map<String, Object> payload) throws Exception {
    var jws = new JsonWebSignature();
    jws.setPayload(json(payload));
    jws.setAlgorithmHeaderValue(alg);
    jws.setHeader("typ", "JWT");
    jws.setKey(jose4jKey(alg, true));
    return jws.getCompactSerialization();
  }

  static void jose4jVerify(String alg, String token) throws Exception {
    new JwtConsumerBuilder()
        .setVerificationKey(jose4jKey(alg, false))
        .setJwsAlgorithmConstraints(AlgorithmConstraints.ConstraintType.PERMIT, alg)
        .setSkipDefaultAudienceValidation()
        .build()
        .processToClaims(token);
  }

  static void jose4jGithub(Map<String, Object> github) throws Exception {
    new JwtConsumerBuilder()
        .setVerificationKeyResolver(new JwksVerificationKeyResolver(new JsonWebKeySet(json(github.get("jwks"))).getJsonWebKeys()))
        .setJwsAlgorithmConstraints(AlgorithmConstraints.ConstraintType.PERMIT, "RS256")
        .setExpectedIssuer((String) github.get("issuer"))
        .setExpectedAudience((String) github.get("audience"))
        .setRequireExpirationTime()
        .build()
        .processToClaims((String) github.get("token"));
  }

  static io.fusionauth.jwt.Signer fusionSigner(String alg) {
    return switch (alg) {
      case "HS256" -> io.fusionauth.jwt.hmac.HMACSigner.newSHA256Signer(hmac);
      case "RS256" -> io.fusionauth.jwt.rsa.RSASigner.newSHA256Signer(pem(alg, true));
      case "PS256" -> io.fusionauth.jwt.rsa.RSAPSSSigner.newSHA256Signer(pem(alg, true));
      case "ES256" -> io.fusionauth.jwt.ec.ECSigner.newSHA256Signer(pem(alg, true));
      case "ES384" -> io.fusionauth.jwt.ec.ECSigner.newSHA384Signer(pem(alg, true));
      case "ES512" -> io.fusionauth.jwt.ec.ECSigner.newSHA512Signer(pem(alg, true));
      case "Ed25519" -> io.fusionauth.jwt.ed.EdDSASigner.newSigner(pem(alg, true));
      default -> throw new IllegalArgumentException("Unsupported algorithm " + alg);
    };
  }

  static io.fusionauth.jwt.Verifier fusionVerifier(String alg) {
    return switch (alg) {
      case "HS256" -> io.fusionauth.jwt.hmac.HMACVerifier.newVerifier(hmac);
      case "RS256" -> io.fusionauth.jwt.rsa.RSAVerifier.newVerifier(pem(alg, false));
      case "PS256" -> io.fusionauth.jwt.rsa.RSAPSSVerifier.newVerifier(pem(alg, false));
      case "ES256", "ES384", "ES512" -> io.fusionauth.jwt.ec.ECVerifier.newVerifier(pem(alg, false));
      case "Ed25519" -> io.fusionauth.jwt.ed.EdDSAVerifier.newVerifier((PublicKey) verificationKey(alg));
      default -> throw new IllegalArgumentException("Unsupported algorithm " + alg);
    };
  }

  static ZonedDateTime fusionTime(Object seconds) {
    return ZonedDateTime.ofInstant(Instant.ofEpochSecond(((Number) seconds).longValue()), ZoneOffset.UTC);
  }

  static String fusionSign(String alg, Map<String, Object> payload) {
    var jwt = new io.fusionauth.jwt.domain.JWT();
    for (var claim : payload.entrySet()) {
      switch (claim.getKey()) {
        case "sub" -> jwt.setSubject((String) claim.getValue());
        case "iat" -> jwt.setIssuedAt(fusionTime(claim.getValue()));
        case "exp" -> jwt.setExpiration(fusionTime(claim.getValue()));
        default -> jwt.addClaim(claim.getKey(), claim.getValue());
      }
    }
    return io.fusionauth.jwt.domain.JWT.getEncoder().encode(jwt, fusionSigner(alg));
  }

  static void fusionVerify(String alg, String token) {
    io.fusionauth.jwt.domain.JWT.getDecoder().decode(token, fusionVerifier(alg));
  }

  static void fusionKey(String json) {
    JSONWebKey.parse(io.fusionauth.jwt.json.Mapper.deserialize(json.getBytes(StandardCharsets.UTF_8), JSONWebKey.class));
  }

  static void fusionGithub(Map<String, Object> github) {
    var verifier = io.fusionauth.jwt.rsa.RSAVerifier.newVerifier((String) github.get("public_pem"));
    io.fusionauth.jwt.domain.JWT.getDecoder().decode((String) github.get("token"), verifier);
  }

  static Map<String, Object> attempt(Loader action, String json) {
    try {
      action.load(json);
      return new LinkedHashMap<>(Map.of("ok", true));
    } catch (Throwable error) {
      return new LinkedHashMap<>(Map.of("ok", false, "error", message(error)));
    }
  }

  static String message(Throwable error) {
    var text = error.getClass().getSimpleName() + ": " + error.getMessage();
    return text.length() > 200 ? text.substring(0, 200) : text;
  }

  @SuppressWarnings("unchecked")
  static void loadKeys(Map<String, Object> input) throws Exception {
    var keys = (Map<String, Map<String, Object>>) input.get("keys");
    KEYS = keys;
    keyForAlgorithm = (Map<String, String>) input.get("key_for_algorithm");
    hmac = ((String) keys.get("hmac").get("secret")).getBytes(StandardCharsets.UTF_8);
    hmacKey = new SecretKeySpec(hmac, "HmacSHA256");
    var factories = Map.of("rsa", "RSA", "p256", "EC", "p384", "EC", "p521", "EC", "ed25519", "Ed25519");
    for (var entry : factories.entrySet()) {
      var key = keys.get(entry.getKey());
      var factory = KeyFactory.getInstance(entry.getValue());
      PRIVATE_KEYS.put(entry.getKey(), factory.generatePrivate(new PKCS8EncodedKeySpec(der((String) key.get("private_pem")))));
      PUBLIC_KEYS.put(entry.getKey(), factory.generatePublic(new X509EncodedKeySpec(der((String) key.get("public_pem")))));
    }
    var ed25519 = keys.get("ed25519");
    OKP_PRIVATE.put("ed25519", OctetKeyPair.parse(MAPPER.writeValueAsString(ed25519.get("private_jwk"))));
    OKP_PUBLIC.put("ed25519", OctetKeyPair.parse(MAPPER.writeValueAsString(ed25519.get("public_jwk"))));
  }

  @SuppressWarnings("unchecked")
  public static void main(String[] args) throws Exception {
    var mode = args[0];
    var work = new File(args[1]);
    Map<String, Object> input = MAPPER.readValue(new File(work, "input.json"), Map.class);
    loadKeys(input);

    var libraries = List.of(
        new Library("jjwt", List.of("HS256", "RS256", "PS256", "ES256", "ES384", "ES512", "EdDSA"), Interop::jjwtSign, Interop::jjwtVerify,
            json -> Jwks.setParser().build().parse(json), json -> Jwks.parser().build().parse(json), Interop::jjwtGithub),
        new Library("nimbus-jose-jwt", ALL, Interop::nimbusSign, Interop::nimbusVerify, JWKSet::parse, JWK::parse, Interop::nimbusGithub),
        new Library(
            "java-jwt",
            List.of("HS256", "RS256", "ES256", "ES384", "ES512"),
            (alg, payload) -> JWT.create().withHeader(Map.of("typ", "JWT")).withPayload(payload).sign(auth0Algorithm(alg)),
            (alg, token) -> JWT.require(auth0Algorithm(alg)).build().verify(token),
            null, null, Interop::auth0Github),
        new Library("jose4j", List.of("HS256", "RS256", "PS256", "ES256", "ES384", "ES512", "EdDSA"), Interop::jose4jSign,
            Interop::jose4jVerify, JsonWebKeySet::new, json -> JsonWebKey.Factory.newJwk(json), Interop::jose4jGithub),
        new Library("fusionauth-jwt", List.of("HS256", "RS256", "PS256", "ES256", "ES384", "ES512", "Ed25519"), Interop::fusionSign,
            Interop::fusionVerify, null, Interop::fusionKey, Interop::fusionGithub));

    var algorithms = (List<String>) input.get("algorithms");
    var payloads = (List<Map<String, Object>>) input.get("payloads");
    var entries = new ArrayList<Map<String, Object>>();

    for (var library : libraries) {
      var entry = new LinkedHashMap<String, Object>();
      entry.put("name", library.name());
      entry.put("version", System.getProperty("version." + library.name(), "unknown"));
      if (mode.equals("produce")) {
        var tokens = new LinkedHashMap<String, List<String>>();
        var errors = new LinkedHashMap<String, String>();
        var unsupported = new ArrayList<String>();
        for (var alg : algorithms) {
          if (!library.algorithms().contains(alg)) {
            unsupported.add(alg);
            continue;
          }
          try {
            var list = new ArrayList<String>();
            for (var payload : payloads) {
              list.add(library.signer().sign(alg, new LinkedHashMap<>(payload)));
            }
            tokens.put(alg, list);
          } catch (Throwable error) {
            errors.put(alg, message(error));
          }
        }
        entry.put("tokens", tokens);
        entry.put("errors", errors);
        entry.put("unsupported", unsupported);
      } else if (mode.equals("verify")) {
        Map<String, Object> verify = MAPPER.readValue(new File(work, "verify.json"), Map.class);
        var results = new LinkedHashMap<String, Object>();
        for (var item : (List<Map<String, String>>) verify.get("tokens")) {
          if (!library.algorithms().contains(item.get("alg"))) {
            results.put(item.get("id"), Map.of("ok", false, "unsupported", true));
            continue;
          }
          try {
            library.verifier().verify(item.get("alg"), item.get("token"));
            results.put(item.get("id"), Map.of("ok", true));
          } catch (Throwable error) {
            results.put(item.get("id"), Map.of("ok", false, "error", message(error)));
          }
        }
        entry.put("results", results);
      } else if (mode.equals("keys")) {
        Map<String, Object> github = MAPPER.readValue(new File(work, "github-token.json"), Map.class);
        Map<String, Object> keysets = MAPPER.readValue(new File(work, "keysets.json"), Map.class);
        if (github.get("error") != null) {
          entry.put("github", Map.of("ok", false, "error", github.get("error")));
        } else {
          entry.put("github", attempt(ignored -> library.github().verify(github), ""));
        }
        if (library.keyLoader() == null) {
          entry.put("jwks_unsupported", true);
        } else {
          var sets = new LinkedHashMap<String, Object>();
          for (var provider : (List<Map<String, Object>>) keysets.get("providers")) {
            var jwks = (Map<String, Object>) provider.get("jwks");
            var keys = new ArrayList<Object>();
            for (var key : (List<Object>) jwks.get("keys")) {
              keys.add(attempt(library.keyLoader(), json(key)));
            }
            var loaded = library.setLoader() == null
                ? new LinkedHashMap<String, Object>(Map.of("ok", false, "unsupported", true))
                : attempt(library.setLoader(), json(jwks));
            loaded.put("keys", keys);
            sets.put((String) provider.get("provider"), loaded);
          }
          entry.put("jwks", sets);
        }
      } else {
        throw new IllegalArgumentException("Unknown mode " + mode);
      }
      entries.add(entry);
    }

    var directory = new File(work, Map.of("produce", "produced", "verify", "verified", "keys", "loaded").get(mode));
    directory.mkdirs();
    MAPPER.writerWithDefaultPrettyPrinter().writeValue(new File(directory, "java.json"), Map.of("language", "java", "libraries", entries));
  }
}
