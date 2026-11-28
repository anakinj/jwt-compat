# frozen_string_literal: true

require 'json'
require 'openssl'
require 'fileutils'
require 'jwt'
require 'json/jwt'

mode, work = ARGV
input = JSON.parse(File.read(File.join(work, 'input.json')))
keys = input.fetch('keys')

SIGNING_KEYS = {
  'HS256' => keys.fetch('hs256'),
  'RS256' => OpenSSL::PKey.read(keys.fetch('rsa_private')),
  'ES256' => OpenSSL::PKey.read(keys.fetch('ec_private'))
}.freeze

VERIFICATION_KEYS = {
  'HS256' => keys.fetch('hs256'),
  'RS256' => OpenSSL::PKey.read(keys.fetch('rsa_public')),
  'ES256' => OpenSSL::PKey.read(keys.fetch('ec_public'))
}.freeze

LIBRARIES = [
  {
    name: 'jwt',
    gem: 'jwt',
    sign: ->(alg, payload) { JWT.encode(payload, SIGNING_KEYS.fetch(alg), alg) },
    verify: ->(alg, token) { JWT.decode(token, VERIFICATION_KEYS.fetch(alg), true, algorithm: alg) }
  },
  {
    name: 'json-jwt',
    gem: 'json-jwt',
    sign: ->(alg, payload) { JSON::JWT.new(payload).sign(SIGNING_KEYS.fetch(alg), alg.to_sym).to_s },
    verify: ->(alg, token) { JSON::JWT.decode(token, VERIFICATION_KEYS.fetch(alg), [alg.to_sym]) }
  }
].freeze

def message(error)
  "#{error.class}: #{error.message}"[0, 200]
end

def write(work, directory, result)
  FileUtils.mkdir_p(File.join(work, directory))
  File.write(File.join(work, directory, "#{result.fetch(:language)}.json"), JSON.pretty_generate(result))
end

libraries = LIBRARIES.map do |library|
  entry = { name: library.fetch(:name), version: Gem.loaded_specs.fetch(library.fetch(:gem)).version.to_s }
  case mode
  when 'produce'
    entry[:tokens] = {}
    entry[:errors] = {}
    input.fetch('algorithms').each do |alg|
      entry[:tokens][alg] = input.fetch('payloads').map { |payload| library.fetch(:sign).call(alg, payload) }
    rescue StandardError, ScriptError => e
      entry[:tokens].delete(alg)
      entry[:errors][alg] = message(e)
    end
  when 'verify'
    tokens = JSON.parse(File.read(File.join(work, 'verify.json'))).fetch('tokens')
    entry[:results] = tokens.to_h do |item|
      library.fetch(:verify).call(item.fetch('alg'), item.fetch('token'))
      [item.fetch('id'), { ok: true }]
    rescue StandardError, ScriptError => e
      [item.fetch('id'), { ok: false, error: message(e) }]
    end
  else
    abort "Unknown mode #{mode}"
  end
  entry
end

write(work, mode == 'produce' ? 'produced' : 'verified', { language: 'ruby', libraries: libraries })
