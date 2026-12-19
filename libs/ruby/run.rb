# frozen_string_literal: true

require 'json'
require 'openssl'
require 'fileutils'
require 'rbconfig'
require 'jwt'

mode, work, only = ARGV
input = JSON.parse(File.read(File.join(work, 'input.json')))
KEYS = input.fetch('keys')
KEY_FOR_ALGORITHM = input.fetch('key_for_algorithm')
ML_DSA = %w[ML-DSA-44 ML-DSA-65 ML-DSA-87].freeze

def b64url_decode(value)
  (value + ('=' * (-value.length % 4))).tr('-_', '+/').unpack1('m0')
end

def pem(alg, use)
  KEYS.fetch(KEY_FOR_ALGORITHM.fetch(alg)).fetch(use == :sign ? 'private_pem' : 'public_pem')
end

def key_for(alg, use)
  name = KEY_FOR_ALGORITHM.fetch(alg)
  entry = KEYS.fetch(name)
  case name
  when 'hmac' then entry.fetch('secret')
  when 'ed25519'
    if use == :sign
      Ed25519::SigningKey.new(b64url_decode(entry.fetch('private_jwk').fetch('d')))
    else
      Ed25519::VerifyKey.new(b64url_decode(entry.fetch('public_jwk').fetch('x')))
    end
  else
    OpenSSL::PKey.read(pem(alg, use))
  end
end

LIBRARIES = [
  {
    name: 'jwt',
    gem: 'jwt',
    requires: %w[jwt/eddsa],
    algorithms: %w[HS256 RS256 PS256 ES256 ES384 ES512 EdDSA Ed25519] + ML_DSA,
    sign: ->(alg, payload) { JWT.encode(payload, key_for(alg, :sign), alg) },
    verify: ->(alg, token) { JWT.decode(token, key_for(alg, :verify), true, algorithm: alg) },
    load_set: ->(jwks) { JWT::JWK::Set.new(jwks) },
    load_key: ->(jwk, _alg) { JWT::JWK.import(jwk).verify_key },
    github: lambda { |github|
      JWT.decode(github.fetch('token'), nil, true, algorithms: ['RS256'], jwks: github.fetch('jwks'),
                                                   iss: github.fetch('issuer'), verify_iss: true,
                                                   aud: github.fetch('audience'), verify_aud: true)
    }
  },
  {
    name: 'json-jwt',
    gem: 'json-jwt',
    requires: %w[json/jwt],
    algorithms: %w[HS256 RS256 PS256 ES256 ES384 ES512],
    sign: ->(alg, payload) { JSON::JWT.new(payload).sign(key_for(alg, :sign), alg.to_sym).to_s },
    verify: ->(alg, token) { JSON::JWT.decode(token, key_for(alg, :verify), [alg.to_sym]) },
    load_set: ->(jwks) { JSON::JWK::Set.new(jwks) },
    load_key: ->(jwk, _alg) { JSON::JWK.new(jwk).to_key },
    github: ->(github) { JSON::JWT.decode(github.fetch('token'), JSON::JWK::Set.new(github.fetch('jwks')), [:RS256]) }
  },
  {
    name: 'jwt-pq',
    gem: 'jwt-pq',
    requires: %w[jwt/pq],
    isolated: true,
    algorithms: ML_DSA,
    sign: lambda { |alg, payload|
      JWT.encode(payload, JWT::PQ::Key.from_pem_pair(public_pem: pem(alg, :verify), private_pem: pem(alg, :sign)), alg)
    },
    verify: ->(alg, token) { JWT.decode(token, JWT::PQ::Key.from_pem(pem(alg, :verify)), true, algorithm: alg) }
  },
  {
    name: 'pq_crypto-jwt',
    gem: 'pq_crypto-jwt',
    requires: %w[pq_crypto/jwt],
    isolated: true,
    setup: -> { PQCrypto::JWT.register! },
    algorithms: ML_DSA,
    sign: lambda { |alg, payload|
      private_jwk = KEYS.fetch(KEY_FOR_ALGORITHM.fetch(alg)).fetch('private_jwk')
      JWT.encode(payload, PQCrypto::JWT::JWK.secret_key_from_jwk(private_jwk), alg)
    },
    verify: ->(alg, token) { JWT.decode(token, PQCrypto::JWT::Keys.public_from_pem(pem(alg, :verify)), true, algorithm: alg) }
  }
].freeze

def message(error)
  "#{error.class}: #{error.message}"[0, 200]
end

def attempt
  yield
  { ok: true }
rescue StandardError, ScriptError => e
  { ok: false, error: message(e) }
end

def run_library(library, mode, work, input)
  supported = library.fetch(:algorithms)
  entry = { name: library.fetch(:name), version: Gem.loaded_specs.fetch(library.fetch(:gem)).version.to_s }
  extras = []
  extras << "jwt-eddsa #{Gem.loaded_specs.fetch('jwt-eddsa').version}" if library.fetch(:name) == 'jwt'
  extras << "json #{JSON::VERSION}" if %w[jwt json-jwt].include?(library.fetch(:name))
  entry[:version] += " (#{extras.join(', ')})" unless extras.empty?
  case mode
  when 'produce'
    entry[:tokens] = {}
    entry[:errors] = {}
    entry[:unsupported] = input.fetch('algorithms') - supported
    (input.fetch('algorithms') & supported).each do |alg|
      entry[:tokens][alg] = input.fetch('payloads').map { |payload| library.fetch(:sign).call(alg, payload) }
    rescue StandardError, ScriptError => e
      entry[:tokens].delete(alg)
      entry[:errors][alg] = message(e)
    end
  when 'verify'
    tokens = JSON.parse(File.read(File.join(work, 'verify.json'))).fetch('tokens')
    entry[:results] = tokens.to_h do |item|
      next [item.fetch('id'), { ok: false, unsupported: true }] unless supported.include?(item.fetch('alg'))

      library.fetch(:verify).call(item.fetch('alg'), item.fetch('token'))
      [item.fetch('id'), { ok: true }]
    rescue StandardError, ScriptError => e
      [item.fetch('id'), { ok: false, error: message(e) }]
    end
  when 'keys'
    github = JSON.parse(File.read(File.join(work, 'github-token.json')))
    providers = JSON.parse(File.read(File.join(work, 'keysets.json'))).fetch('providers')
    entry[:github] = if !library[:github] then { ok: false, unsupported: true }
                     elsif github['error'] then { ok: false, error: github['error'] }
                     else attempt { library.fetch(:github).call(github) }
                     end
    unless library[:load_key]
      entry[:jwks_unsupported] = true
      return entry
    end

    entry[:jwks] = providers.to_h do |provider|
      keys = provider.fetch('jwks').fetch('keys').zip(provider.fetch('algorithms')).map do |jwk, alg|
        attempt { library.fetch(:load_key).call(jwk, alg) }
      end
      [provider.fetch('provider'), attempt { library.fetch(:load_set).call(provider.fetch('jwks')) }.merge(keys: keys)]
    end
  else
    abort "Unknown mode #{mode}"
  end
  entry
end

if only
  library = LIBRARIES.find { |candidate| candidate[:name] == only } or abort "Unknown library #{only}"
  library.fetch(:requires).each { |path| require path }
  library[:setup]&.call
  puts JSON.generate(run_library(library, mode, work, input))
  exit
end

shared, isolated = LIBRARIES.partition { |library| !library[:isolated] }
shared.flat_map { |library| library.fetch(:requires) }.each { |path| require path }
libraries = shared.map { |library| run_library(library, mode, work, input) }
isolated.each do |library|
  output = IO.popen([RbConfig.ruby, __FILE__, mode, work, library.fetch(:name)], &:read)
  if $?.success?
    libraries << JSON.parse(output)
  else
    warn "#{library.fetch(:name)} failed in #{mode}"
  end
end

directory = File.join(work, { 'produce' => 'produced', 'verify' => 'verified', 'keys' => 'loaded' }.fetch(mode))
FileUtils.mkdir_p(directory)
File.write(File.join(directory, 'ruby.json'), JSON.pretty_generate({ language: 'ruby', libraries: libraries }))
