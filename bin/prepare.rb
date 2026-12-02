# frozen_string_literal: true

require 'json'
require 'openssl'
require 'fileutils'

work = ARGV.fetch(0, 'work')
FileUtils.mkdir_p(work)

def b64url(data)
  [data].pack('m0').tr('+/', '-_').delete('=')
end

def bn(value, size = nil)
  bytes = value.to_s(2)
  size ? bytes.rjust(size, "\x00".b) : bytes
end

HMAC_SECRET = OpenSSL::Random.random_bytes(32).unpack1('H*')
RSA_KEY = OpenSSL::PKey::RSA.new(2048)
EC_KEYS = {
  'p256' => [OpenSSL::PKey::EC.generate('prime256v1'), 'P-256', 32],
  'p384' => [OpenSSL::PKey::EC.generate('secp384r1'), 'P-384', 48],
  'p521' => [OpenSSL::PKey::EC.generate('secp521r1'), 'P-521', 66]
}.freeze
ED25519_KEY = OpenSSL::PKey.generate_key('ED25519')
ML_DSA_KEYS = {
  'mldsa44' => ['ML-DSA-44', '2.16.840.1.101.3.4.3.17'],
  'mldsa65' => ['ML-DSA-65', '2.16.840.1.101.3.4.3.18'],
  'mldsa87' => ['ML-DSA-87', '2.16.840.1.101.3.4.3.19']
}.to_h do |name, (alg, oid)|
  seed = OpenSSL::Random.random_bytes(32)
  [name, { alg: alg, oid: oid, seed: seed, key: OpenSSL::PKey.generate_key(alg, 'hexseed' => seed.unpack1('H*')) }]
end.freeze

def rsa_jwk(key)
  public_jwk = { 'kty' => 'RSA', 'n' => b64url(bn(key.n)), 'e' => b64url(bn(key.e)) }
  private_jwk = public_jwk.merge(
    'd' => b64url(bn(key.d)), 'p' => b64url(bn(key.p)), 'q' => b64url(bn(key.q)),
    'dp' => b64url(bn(key.dmp1)), 'dq' => b64url(bn(key.dmq1)), 'qi' => b64url(bn(key.iqmp))
  )
  [public_jwk, private_jwk]
end

def ec_jwk(key, crv, size)
  point = key.public_key.to_bn(:uncompressed).to_s(2)
  public_jwk = { 'kty' => 'EC', 'crv' => crv, 'x' => b64url(point[1, size]), 'y' => b64url(point[1 + size, size]) }
  [public_jwk, public_jwk.merge('d' => b64url(bn(key.private_key, size)))]
end

def ed25519_jwk(key)
  public_jwk = { 'kty' => 'OKP', 'crv' => 'Ed25519', 'x' => b64url(key.raw_public_key) }
  [public_jwk, public_jwk.merge('d' => b64url(key.raw_private_key))]
end

def ml_dsa_jwk(entry)
  public_jwk = { 'kty' => 'AKP', 'alg' => entry[:alg], 'pub' => b64url(entry[:key].raw_public_key) }
  [public_jwk, public_jwk.merge('priv' => b64url(entry[:seed]))]
end

def seed_only_pem(entry)
  der = OpenSSL::ASN1::Sequence([
    OpenSSL::ASN1::Integer(0),
    OpenSSL::ASN1::Sequence([OpenSSL::ASN1::ObjectId(entry[:oid])]),
    OpenSSL::ASN1::OctetString(OpenSSL::ASN1::ASN1Data.new(entry[:seed], 0, :CONTEXT_SPECIFIC).to_der)
  ]).to_der
  raise "Seed-only key for #{entry[:alg]} does not match" unless OpenSSL::PKey.read(der).raw_public_key == entry[:key].raw_public_key

  "-----BEGIN PRIVATE KEY-----\n#{[der].pack('m0').scan(/.{1,64}/).join("\n")}\n-----END PRIVATE KEY-----\n"
end

def key_entry(key, jwks, private_pem: key.private_to_pem)
  { 'private_pem' => private_pem, 'public_pem' => key.public_to_pem, 'public_jwk' => jwks[0], 'private_jwk' => jwks[1] }
end

keys = {
  'hmac' => { 'secret' => HMAC_SECRET },
  'rsa' => key_entry(RSA_KEY, rsa_jwk(RSA_KEY)),
  'ed25519' => key_entry(ED25519_KEY, ed25519_jwk(ED25519_KEY))
}
EC_KEYS.each { |name, (key, crv, size)| keys[name] = key_entry(key, ec_jwk(key, crv, size)) }
ML_DSA_KEYS.each do |name, entry|
  keys[name] = key_entry(entry[:key], ml_dsa_jwk(entry), private_pem: seed_only_pem(entry))
end

KEY_FOR_ALGORITHM = {
  'HS256' => 'hmac', 'RS256' => 'rsa', 'PS256' => 'rsa',
  'ES256' => 'p256', 'ES384' => 'p384', 'ES512' => 'p521',
  'EdDSA' => 'ed25519', 'Ed25519' => 'ed25519',
  'ML-DSA-44' => 'mldsa44', 'ML-DSA-65' => 'mldsa65', 'ML-DSA-87' => 'mldsa87'
}.freeze
ALGORITHMS = KEY_FOR_ALGORITHM.keys.freeze

def ecdsa_raw(der, size)
  OpenSSL::ASN1.decode(der).value.map { |integer| bn(integer.value, size) }.join
end

def sign(alg, input, pss_salt: :digest)
  case alg
  when 'HS256' then OpenSSL::HMAC.digest('SHA256', HMAC_SECRET, input)
  when 'RS256' then RSA_KEY.sign('SHA256', input)
  when 'PS256' then RSA_KEY.sign_pss('SHA256', input, salt_length: pss_salt, mgf1_hash: 'SHA256')
  when 'ES256', 'ES384', 'ES512'
    key, _, size = EC_KEYS.fetch(KEY_FOR_ALGORITHM.fetch(alg))
    ecdsa_raw(key.sign("SHA#{alg[2, 3]}", input), size)
  when 'EdDSA', 'Ed25519' then ED25519_KEY.sign(nil, input)
  when /\AML-DSA-/ then ML_DSA_KEYS.fetch(KEY_FOR_ALGORITHM.fetch(alg))[:key].sign(nil, input)
  end
end

ENCODINGS = {
  url: ->(data) { b64url(data) },
  url_padded: ->(data) { [data].pack('m0').tr('+/', '-_') },
  standard: ->(data) { [data].pack('m0') }
}.freeze

def build(alg, payload, encoding: :url, header: {}, signature: nil, pss_salt: :digest)
  encode = ENCODINGS.fetch(encoding)
  encoded_header = encode.call(JSON.generate({ 'alg' => alg, 'typ' => 'JWT' }.merge(header)))
  encoded_payload = encode.call(JSON.generate(payload))
  signing_input = "#{encoded_header}.#{encoded_payload}"
  raw_signature = signature ? signature.call(signing_input) : sign(alg, signing_input, pss_salt: pss_salt)
  [encoded_header, encoded_payload, encode.call(raw_signature)]
end

def build_json(alg, header_json, payload_json)
  signing_input = "#{b64url(header_json)}.#{b64url(payload_json)}"
  [*signing_input.split('.'), b64url(sign(alg, signing_input))]
end

def repeat_member(json, name, value)
  "#{json.delete_suffix('}')},#{JSON.generate(name)}:#{JSON.generate(value)}}"
end

EXPIRED = 1_700_003_600

def nested(alg, inner)
  build_json(alg, JSON.generate('alg' => alg, 'typ' => 'JWT', 'cty' => 'JWT'), inner)
end

def inner_token(payload, secret: HMAC_SECRET)
  header = b64url(JSON.generate('alg' => 'HS256', 'typ' => 'JWT'))
  body = b64url(JSON.generate(payload))
  "#{header}.#{body}.#{b64url(OpenSSL::HMAC.digest('SHA256', secret, "#{header}.#{body}"))}"
end

def unsigned_inner_token(payload)
  "#{b64url(JSON.generate('alg' => 'none', 'typ' => 'JWT'))}.#{b64url(JSON.generate(payload))}."
end

def high_s(input)
  key, = EC_KEYS.fetch('p256')
  r, s = OpenSSL::ASN1.decode(key.sign('SHA256', input)).value.map { |integer| integer.value.to_i }
  order = key.group.order.to_i
  s = order - s if s <= order / 2
  bn(OpenSSL::BN.new(r), 32) + bn(OpenSSL::BN.new(s), 32)
end

ENCODING_ALGORITHMS = %w[HS256 RS256 ES256].freeze
NOT_BEFORE = 4_000_000_000
B64URL_ALPHABET = [*'A'..'Z', *'a'..'z', *'0'..'9', '-', '_'].join.freeze

# Keys an attacker controls, for the token that carries its own key in the header.
ATTACKER_KEYS = { 'RS256' => OpenSSL::PKey::RSA.new(2048), 'ES256' => OpenSSL::PKey::EC.generate('prime256v1') }.freeze

# The public keys exactly as the runners hand them to the libraries.
PUBLIC_PEMS = { 'RS256' => RSA_KEY.public_to_pem, 'ES256' => EC_KEYS.fetch('p256').first.public_to_pem }.freeze

def b64url_decode(data)
  (data.tr('-_', '+/') + ('=' * (-data.length % 4))).unpack1('m0')
end

# Sets the lowest unused bit of the last character, which still decodes to the same bytes.
def spare_bits(segment)
  raise "#{segment.length} characters have no unused bits" if (segment.length % 4).zero?

  segment[0...-1] + B64URL_ALPHABET[B64URL_ALPHABET.index(segment[-1]) + 1]
end

def embedded_key(alg, payload)
  key = ATTACKER_KEYS.fetch(alg)
  jwk = alg == 'RS256' ? rsa_jwk(key).first : ec_jwk(key, 'P-256', 32).first
  build(alg, payload, header: { 'jwk' => jwk }, signature: lambda { |input|
    alg == 'RS256' ? key.sign('SHA256', input) : ecdsa_raw(key.sign('SHA256', input), 32)
  })
end

def invalid_utf8(alg, payload)
  claims = JSON.generate(payload).b.sub('"sub":"interop"'.b, "\"sub\":\"interop\xFF\"".b)
  raise 'No sub claim to change' unless claims.include?("\xFF".b)

  build_json(alg, JSON.generate('alg' => alg, 'typ' => 'JWT'), claims)
end

VARIANTS = [
  ['canonical', ALGORITHMS, ->(alg, payload) { build(alg, payload) }, ->(_) { true }],
  ['padded_signature', ENCODING_ALGORITHMS, lambda { |alg, payload|
    header, body, signature = build(alg, payload)
    [header, body, signature + ('=' * (-signature.length % 4))]
  }, ->(segments) { segments[2].end_with?('=') }],
  ['standard_alphabet_signature', ENCODING_ALGORITHMS, lambda { |alg, payload|
    header, body, signature = build(alg, payload)
    [header, body, signature.tr('-_', '+/')]
  }, ->(segments) { segments[2].match?(%r{[+/]}) }],
  ['padded_everywhere', ENCODING_ALGORITHMS, ->(alg, payload) { build(alg, payload, encoding: :url_padded) },
   ->(segments) { segments[1].end_with?('=') && segments[2].end_with?('=') }],
  ['standard_base64_everywhere', ENCODING_ALGORITHMS, ->(alg, payload) { build(alg, payload, encoding: :standard) },
   ->(segments) { segments[1].end_with?('=') && segments[1].match?(%r{[+/]}) && segments[2].match?(%r{[+/]}) }],
  ['noncanonical_signature', ENCODING_ALGORITHMS, lambda { |alg, payload|
    header, body, signature = build(alg, payload)
    [header, body, spare_bits(signature)]
  }, ->(_) { true }],
  ['line_break_signature', ENCODING_ALGORITHMS, lambda { |alg, payload|
    header, body, signature = build(alg, payload)
    [header, body, signature.dup.insert(signature.length / 8 * 4, "\n")]
  }, ->(_) { true }],
  ['trailing_dot', ENCODING_ALGORITHMS, ->(alg, payload) { [*build(alg, payload), ''] }, ->(_) { true }],
  ['alg_none', ENCODING_ALGORITHMS, lambda { |alg, payload|
    build(alg, payload, header: { 'alg' => 'none' }, signature: ->(_) { '' })
  }, ->(_) { true }],
  ['hmac_public_key', %w[RS256 ES256], lambda { |alg, payload|
    build(alg, payload, header: { 'alg' => 'HS256' },
                        signature: ->(input) { OpenSSL::HMAC.digest('SHA256', PUBLIC_PEMS.fetch(alg), input) })
  }, ->(_) { true }],
  ['ecdsa_zero', %w[ES256 ES384 ES512], lambda { |alg, payload|
    _, _, size = EC_KEYS.fetch(KEY_FOR_ALGORITHM.fetch(alg))
    build(alg, payload, signature: ->(_) { "\x00".b * (2 * size) })
  }, ->(_) { true }],
  ['embedded_jwk', %w[RS256 ES256], ->(alg, payload) { embedded_key(alg, payload) }, ->(_) { true }],
  ['unknown_crit', %w[HS256], lambda { |alg, payload|
    build(alg, payload, header: { 'crit' => ['urn:example:unknown'], 'urn:example:unknown' => true })
  }, ->(_) { true }],
  ['crit_empty', %w[HS256], ->(alg, payload) { build(alg, payload, header: { 'crit' => [] }) }, ->(_) { true }],
  ['crit_alg', %w[HS256], ->(alg, payload) { build(alg, payload, header: { 'crit' => ['alg'] }) }, ->(_) { true }],
  ['alg_case', %w[HS256 Ed25519], lambda { |alg, payload|
    other_case = alg == 'Ed25519' ? 'ED25519' : alg.downcase
    build(alg, payload, header: { 'alg' => other_case }, signature: ->(input) { sign(alg, input) })
  }, ->(_) { true }],
  ['missing_alg', %w[HS256], ->(alg, payload) { build_json(alg, JSON.generate('typ' => 'JWT'), JSON.generate(payload)) }, ->(_) { true }],
  ['nbf_future', %w[HS256], ->(alg, payload) { build(alg, payload.merge('nbf' => NOT_BEFORE)) }, ->(_) { true }],
  ['invalid_utf8', %w[HS256], ->(alg, payload) { invalid_utf8(alg, payload) }, ->(_) { true }],
  ['high_s', %w[ES256], ->(alg, payload) { build(alg, payload, signature: ->(input) { high_s(input) }) }, ->(_) { true }],
  ['der_signature', %w[ES256], lambda { |alg, payload|
    build(alg, payload, signature: ->(input) { EC_KEYS.fetch('p256').first.sign('SHA256', input) })
  }, ->(_) { true }],
  ['ecdsa_long_signature', %w[ES256], lambda { |alg, payload|
    build(alg, payload, signature: ->(input) { ecdsa_raw(EC_KEYS.fetch('p256').first.sign('SHA256', input), 33) })
  }, ->(_) { true }],
  # RSA signatures are deterministic, so this tries payloads until one signs to a value that starts with a zero byte.
  ['rsa_short_signature', %w[RS256], lambda { |alg, payload|
    header, body, signature = build(alg, payload)
    raw = b64url_decode(signature)
    [header, body, b64url(raw.byteslice(1..))] if raw.getbyte(0).zero?
  }, ->(segments) { segments }],
  ['pss_salt_zero', %w[PS256], ->(alg, payload) { build(alg, payload, pss_salt: 0) }, ->(_) { true }],
  ['pss_salt_max', %w[PS256], ->(alg, payload) { build(alg, payload, pss_salt: :max) }, ->(_) { true }],
  ['expired', %w[HS256], ->(alg, payload) { build(alg, payload.merge('exp' => EXPIRED)) }, ->(_) { true }],
  ['duplicate_alg_last_wrong', %w[HS256], lambda { |alg, payload|
    build_json(alg, repeat_member(JSON.generate('alg' => alg, 'typ' => 'JWT'), 'alg', 'HS384'), JSON.generate(payload))
  }, ->(_) { true }],
  ['duplicate_alg_first_wrong', %w[HS256], lambda { |alg, payload|
    build_json(alg, repeat_member(JSON.generate('alg' => 'HS384', 'typ' => 'JWT'), 'alg', alg), JSON.generate(payload))
  }, ->(_) { true }],
  ['duplicate_exp_last_expired', %w[HS256], lambda { |alg, payload|
    build_json(alg, JSON.generate('alg' => alg, 'typ' => 'JWT'), repeat_member(JSON.generate(payload), 'exp', EXPIRED))
  }, ->(_) { true }],
  ['duplicate_exp_first_expired', %w[HS256], lambda { |alg, payload|
    build_json(alg, JSON.generate('alg' => alg, 'typ' => 'JWT'),
               repeat_member(JSON.generate(payload.merge('exp' => EXPIRED)), 'exp', payload.fetch('exp')))
  }, ->(_) { true }],
  ['opaque_payload', %w[HS256], ->(alg, _payload) { build_json(alg, JSON.generate('alg' => alg, 'typ' => 'JWT'), 'interop') }, ->(_) { true }],
  ['nested', %w[HS256], ->(alg, payload) { nested(alg, inner_token(payload)) }, ->(_) { true }],
  ['nested_bad_inner', %w[HS256], ->(alg, payload) { nested(alg, inner_token(payload, secret: 'not-the-secret')) }, ->(_) { true }],
  ['nested_inner_none', %w[HS256], ->(alg, payload) { nested(alg, unsigned_inner_token(payload)) }, ->(_) { true }]
].freeze

CLAIMS = { 'sub' => 'interop', 'iat' => 1_700_000_000, 'exp' => 4_102_444_800 }.freeze

cases = VARIANTS.flat_map do |variant, algorithms, builder, wanted|
  algorithms.map do |alg|
    segments = (0..5000).lazy.map do |attempt|
      builder.call(alg, CLAIMS.merge('case' => variant, 'attempt' => attempt, 'data' => '?>~' * (1 + (attempt % 3))))
    end.find { |candidate| wanted.call(candidate) }
    raise "Could not build #{variant} for #{alg}" unless segments

    { 'id' => "case #{alg} #{variant}", 'source' => 'case', 'alg' => alg, 'variant' => variant, 'token' => segments.join('.') }
  end
end

payloads = (0...12).map { |n| CLAIMS.merge('n' => n, 'data' => '?>~' * n) }

input = {
  'algorithms' => ALGORITHMS,
  'key_for_algorithm' => KEY_FOR_ALGORITHM,
  'keys' => keys,
  'payloads' => payloads,
  'cases' => cases
}

File.write(File.join(work, 'input.json'), JSON.pretty_generate(input))
puts "Wrote #{cases.size} hand-built tokens and #{payloads.size} payloads to #{File.join(work, 'input.json')}"
