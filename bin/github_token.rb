# frozen_string_literal: true

require 'json'
require 'net/http'
require 'openssl'
require 'uri'
require 'fileutils'

work = ARGV.fetch(0, 'work')
FileUtils.mkdir_p(work)
ISSUER = 'https://token.actions.githubusercontent.com'
AUDIENCE = 'jwt-interop'

def get(url, headers = {})
  uri = URI(url)
  response = Net::HTTP.start(uri.host, uri.port, use_ssl: true, open_timeout: 10, read_timeout: 10) do |http|
    http.get(uri.request_uri, { 'User-Agent' => 'jwt-interop', 'Accept' => 'application/json' }.merge(headers))
  end
  raise "HTTP #{response.code} from #{uri.host}" unless response.is_a?(Net::HTTPSuccess)

  JSON.parse(response.body)
end

def b64url_decode(value)
  (value + ('=' * (-value.length % 4))).tr('-_', '+/').unpack1('m0')
end

def rsa_pem(jwk)
  n, e = %w[n e].map { |member| OpenSSL::BN.new(b64url_decode(jwk.fetch(member)), 2) }
  sequence = OpenSSL::ASN1::Sequence([OpenSSL::ASN1::Integer(n), OpenSSL::ASN1::Integer(e)])
  OpenSSL::PKey::RSA.new(sequence.to_der).public_to_pem
end

result =
  begin
    request_url = ENV.fetch('ACTIONS_ID_TOKEN_REQUEST_URL') { raise 'No ID token available, the job needs id-token: write' }
    request_token = ENV.fetch('ACTIONS_ID_TOKEN_REQUEST_TOKEN')
    token = get("#{request_url}&audience=#{AUDIENCE}", 'Authorization' => "bearer #{request_token}").fetch('value')
    header, claims = token.split('.').first(2).map { |segment| JSON.parse(b64url_decode(segment)) }
    jwks = get(get("#{ISSUER}/.well-known/openid-configuration").fetch('jwks_uri'))
    jwk = jwks.fetch('keys').find { |key| key['kid'] == header['kid'] } or raise "No key #{header['kid']} in the JWKS"
    {
      'token' => token, 'issuer' => ISSUER, 'audience' => AUDIENCE, 'alg' => header['alg'], 'kid' => header['kid'],
      'lifetime' => claims['exp'].to_i - claims['iat'].to_i, 'jwks' => jwks, 'jwk' => jwk, 'public_pem' => rsa_pem(jwk)
    }
  rescue StandardError, KeyError => e
    { 'error' => "#{e.class}: #{e.message}"[0, 200] }
  end

File.write(File.join(work, 'github-token.json'), JSON.pretty_generate(result))
puts result['error'] || "Got a #{result['alg']} token valid for #{result['lifetime']} seconds, signed with key #{result['kid']}"
