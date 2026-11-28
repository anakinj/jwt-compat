# frozen_string_literal: true

require 'json'
require 'openssl'
require 'fileutils'
require 'jwt'
require 'jwt/eddsa'
require 'json/jwt'

mode, work = ARGV
input = JSON.parse(File.read(File.join(work, 'input.json')))
KEYS = input.fetch('keys')
KEY_FOR_ALGORITHM = input.fetch('key_for_algorithm')

def b64url_decode(value)
  (value + ('=' * (-value.length % 4))).tr('-_', '+/').unpack1('m0')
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
    OpenSSL::PKey.read(entry.fetch(use == :sign ? 'private_pem' : 'public_pem'))
  end
end

LIBRARIES = [
  {
    name: 'jwt',
    gem: 'jwt',
    algorithms: %w[HS256 RS256 PS256 ES256 ES384 ES512 EdDSA Ed25519],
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
    algorithms: %w[HS256 RS256 PS256 ES256 ES384 ES512],
    sign: ->(alg, payload) { JSON::JWT.new(payload).sign(key_for(alg, :sign), alg.to_sym).to_s },
    verify: ->(alg, token) { JSON::JWT.decode(token, key_for(alg, :verify), [alg.to_sym]) },
    load_set: ->(jwks) { JSON::JWK::Set.new(jwks) },
    load_key: ->(jwk, _alg) { JSON::JWK.new(jwk).to_key },
    github: ->(github) { JSON::JWT.decode(github.fetch('token'), JSON::JWK::Set.new(github.fetch('jwks')), [:RS256]) }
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

libraries = LIBRARIES.map do |library|
  supported = library.fetch(:algorithms)
  entry = { name: library.fetch(:name), version: Gem.loaded_specs.fetch(library.fetch(:gem)).version.to_s }
  entry[:version] += " (jwt-eddsa #{Gem.loaded_specs.fetch('jwt-eddsa').version})" if library.fetch(:name) == 'jwt'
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
    entry[:github] = github['error'] ? { ok: false, error: github['error'] } : attempt { library.fetch(:github).call(github) }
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

directory = File.join(work, { 'produce' => 'produced', 'verify' => 'verified', 'keys' => 'loaded' }.fetch(mode))
FileUtils.mkdir_p(directory)
File.write(File.join(directory, 'ruby.json'), JSON.pretty_generate({ language: 'ruby', libraries: libraries }))
