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
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.MACVerifier;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import io.jsonwebtoken.Jwts;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

public class Interop {
  interface Signer {
    String sign(String alg, Map<String, Object> payload) throws Exception;
  }

  interface Verifier {
    void verify(String alg, String token) throws Exception;
  }

  record Library(String name, Signer signer, Verifier verifier) {}

  static byte[] hmac;
  static SecretKey hmacKey;
  static PrivateKey rsaPrivate;
  static PublicKey rsaPublic;
  static PrivateKey ecPrivate;
  static PublicKey ecPublic;

  static byte[] der(String pem) {
    return Base64.getDecoder().decode(pem.replaceAll("-----[^-]+-----", "").replaceAll("\\s", ""));
  }

  static String jjwtSign(String alg, Map<String, Object> payload) {
    var builder = Jwts.builder().header().type("JWT").and().claims(payload);
    return switch (alg) {
      case "HS256" -> builder.signWith(hmacKey, Jwts.SIG.HS256).compact();
      case "RS256" -> builder.signWith(rsaPrivate, Jwts.SIG.RS256).compact();
      default -> builder.signWith(ecPrivate, Jwts.SIG.ES256).compact();
    };
  }

  static void jjwtVerify(String alg, String token) {
    var parser = switch (alg) {
      case "HS256" -> Jwts.parser().verifyWith(hmacKey);
      case "RS256" -> Jwts.parser().verifyWith(rsaPublic);
      default -> Jwts.parser().verifyWith(ecPublic);
    };
    var jws = parser.build().parseSignedClaims(token);
    if (!alg.equals(jws.getHeader().getAlgorithm())) {
      throw new IllegalStateException("Unexpected algorithm " + jws.getHeader().getAlgorithm());
    }
  }

  static String nimbusSign(String alg, Map<String, Object> payload) throws Exception {
    var header = new JWSHeader.Builder(JWSAlgorithm.parse(alg)).type(JOSEObjectType.JWT).build();
    var jwt = new SignedJWT(header, JWTClaimsSet.parse(payload));
    JWSSigner signer = switch (alg) {
      case "HS256" -> new MACSigner(hmac);
      case "RS256" -> new RSASSASigner(rsaPrivate);
      default -> new ECDSASigner((ECPrivateKey) ecPrivate);
    };
    jwt.sign(signer);
    return jwt.serialize();
  }

  static void nimbusVerify(String alg, String token) throws Exception {
    var jwt = SignedJWT.parse(token);
    if (!alg.equals(jwt.getHeader().getAlgorithm().getName())) {
      throw new IllegalStateException("Unexpected algorithm " + jwt.getHeader().getAlgorithm());
    }
    JWSVerifier verifier = switch (alg) {
      case "HS256" -> new MACVerifier(hmac);
      case "RS256" -> new RSASSAVerifier((RSAPublicKey) rsaPublic);
      default -> new ECDSAVerifier((ECPublicKey) ecPublic);
    };
    if (!jwt.verify(verifier)) {
      throw new IllegalStateException("Signature verification failed");
    }
  }

  static Algorithm auth0Algorithm(String alg) {
    return switch (alg) {
      case "HS256" -> Algorithm.HMAC256(hmac);
      case "RS256" -> Algorithm.RSA256((RSAPublicKey) rsaPublic, (RSAPrivateKey) rsaPrivate);
      default -> Algorithm.ECDSA256((ECPublicKey) ecPublic, (ECPrivateKey) ecPrivate);
    };
  }

  static String message(Throwable error) {
    var text = error.getClass().getSimpleName() + ": " + error.getMessage();
    return text.length() > 200 ? text.substring(0, 200) : text;
  }

  @SuppressWarnings("unchecked")
  public static void main(String[] args) throws Exception {
    var mode = args[0];
    var work = new File(args[1]);
    var mapper = new ObjectMapper();
    Map<String, Object> input = mapper.readValue(new File(work, "input.json"), Map.class);
    var keys = (Map<String, String>) input.get("keys");

    hmac = keys.get("hs256").getBytes(StandardCharsets.UTF_8);
    hmacKey = new SecretKeySpec(hmac, "HmacSHA256");
    rsaPrivate = KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(der(keys.get("rsa_private"))));
    rsaPublic = KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(der(keys.get("rsa_public"))));
    ecPrivate = KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(der(keys.get("ec_private"))));
    ecPublic = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(der(keys.get("ec_public"))));

    var libraries = List.of(
        new Library("jjwt", Interop::jjwtSign, Interop::jjwtVerify),
        new Library("nimbus-jose-jwt", Interop::nimbusSign, Interop::nimbusVerify),
        new Library(
            "java-jwt",
            (alg, payload) -> JWT.create().withHeader(Map.of("typ", "JWT")).withPayload(payload).sign(auth0Algorithm(alg)),
            (alg, token) -> JWT.require(auth0Algorithm(alg)).build().verify(token)));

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
        for (var alg : algorithms) {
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
      } else if (mode.equals("verify")) {
        Map<String, Object> verify = mapper.readValue(new File(work, "verify.json"), Map.class);
        var results = new LinkedHashMap<String, Object>();
        for (var item : (List<Map<String, String>>) verify.get("tokens")) {
          try {
            library.verifier().verify(item.get("alg"), item.get("token"));
            results.put(item.get("id"), Map.of("ok", true));
          } catch (Throwable error) {
            results.put(item.get("id"), Map.of("ok", false, "error", message(error)));
          }
        }
        entry.put("results", results);
      } else {
        throw new IllegalArgumentException("Unknown mode " + mode);
      }
      entries.add(entry);
    }

    var directory = new File(work, mode.equals("produce") ? "produced" : "verified");
    directory.mkdirs();
    mapper.writerWithDefaultPrettyPrinter().writeValue(new File(directory, "java.json"), Map.of("language", "java", "libraries", entries));
  }
}
