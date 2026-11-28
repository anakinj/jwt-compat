# frozen_string_literal: true

require 'json'
require 'openssl'
require 'fileutils'

work = ARGV.fetch(0, 'work')
FileUtils.mkdir_p(work)

ALGORITHMS = %w[HS256 RS256 ES256].freeze
HMAC_SECRET = OpenSSL::Random.random_bytes(32).unpack1('H*')
RSA_KEY = OpenSSL::PKey::RSA.new(2048)
EC_KEY = OpenSSL::PKey::EC.generate('prime256v1')

ENCODINGS = {
  url: ->(data) { [data].pack('m0').tr('+/', '-_').delete('=') },
  url_padded: ->(data) { [data].pack('m0').tr('+/', '-_') },
  standard: ->(data) { [data].pack('m0') }
}.freeze

def sign(alg, input)
  case alg
  when 'HS256' then OpenSSL::HMAC.digest('SHA256', HMAC_SECRET, input)
  when 'RS256' then RSA_KEY.sign('SHA256', input)
  when 'ES256'
    OpenSSL::ASN1.decode(EC_KEY.sign('SHA256', input)).value.map { |i| i.value.to_s(2).rjust(32, "\x00".b) }.join
  end
end

def build(alg, payload, encoding)
  encode = ENCODINGS.fetch(encoding)
  header = encode.call(JSON.generate('alg' => alg, 'typ' => 'JWT'))
  body = encode.call(JSON.generate(payload))
  [header, body, encode.call(sign(alg, "#{header}.#{body}"))]
end

VARIANTS = {
  'canonical' => {
    build: ->(alg, payload) { build(alg, payload, :url) },
    wanted: ->(_segments) { true }
  },
  'padded_signature' => {
    build: lambda { |alg, payload|
      header, body, signature = build(alg, payload, :url)
      [header, body, signature + ('=' * (-signature.length % 4))]
    },
    wanted: ->(segments) { segments[2].end_with?('=') }
  },
  'standard_alphabet_signature' => {
    build: lambda { |alg, payload|
      header, body, signature = build(alg, payload, :url)
      [header, body, signature.tr('-_', '+/')]
    },
    wanted: ->(segments) { segments[2].match?(%r{[+/]}) }
  },
  'padded_everywhere' => {
    build: ->(alg, payload) { build(alg, payload, :url_padded) },
    wanted: ->(segments) { segments[1].end_with?('=') && segments[2].end_with?('=') }
  },
  'standard_base64_everywhere' => {
    build: ->(alg, payload) { build(alg, payload, :standard) },
    wanted: ->(segments) { segments[1].end_with?('=') && segments[1].match?(%r{[+/]}) && segments[2].match?(%r{[+/]}) }
  }
}.freeze

CLAIMS = { 'sub' => 'interop', 'iat' => 1_700_000_000, 'exp' => 4_102_444_800 }.freeze

cases = ALGORITHMS.product(VARIANTS.keys).map do |alg, variant|
  definition = VARIANTS.fetch(variant)
  segments = (0..1000).lazy.map do |nonce|
    definition[:build].call(alg, CLAIMS.merge('case' => variant, 'nonce' => nonce, 'data' => '?>~' * (1 + (nonce % 3))))
  end.find { |candidate| definition[:wanted].call(candidate) }
  raise "Could not build #{variant} for #{alg}" unless segments

  { 'id' => "case #{alg} #{variant}", 'source' => 'case', 'alg' => alg, 'variant' => variant, 'token' => segments.join('.') }
end

payloads = (0...12).map { |n| CLAIMS.merge('n' => n, 'data' => '?>~' * n) }

input = {
  'algorithms' => ALGORITHMS,
  'keys' => {
    'hs256' => HMAC_SECRET,
    'rsa_private' => RSA_KEY.private_to_pem,
    'rsa_public' => RSA_KEY.public_to_pem,
    'ec_private' => EC_KEY.private_to_pem,
    'ec_public' => EC_KEY.public_to_pem
  },
  'payloads' => payloads,
  'cases' => cases
}

File.write(File.join(work, 'input.json'), JSON.pretty_generate(input))
puts "Wrote #{cases.size} hand-built tokens and #{payloads.size} payloads to #{File.join(work, 'input.json')}"
