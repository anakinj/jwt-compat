# frozen_string_literal: true

require 'json'
require 'net/http'
require 'uri'
require 'fileutils'
require 'openssl'

work = ARGV.fetch(0, 'work')
FileUtils.mkdir_p(work)

ISSUERS = {
  'Apple' => 'https://appleid.apple.com',
  'Atlassian' => 'https://auth.atlassian.com',
  'Connect2id demo' => 'https://demo.c2id.com',
  'Facebook' => 'https://www.facebook.com',
  'GitHub Actions' => 'https://token.actions.githubusercontent.com',
  'GitLab' => 'https://gitlab.com',
  'Google' => 'https://accounts.google.com',
  'JumpCloud' => 'https://oauth.id.jumpcloud.com',
  'Kakao' => 'https://kauth.kakao.com',
  'LINE' => 'https://access.line.me',
  'LinkedIn' => 'https://www.linkedin.com/oauth',
  'Microsoft Entra ID' => 'https://login.microsoftonline.com/common/v2.0',
  'Microsoft account' => 'https://login.live.com',
  'Salesforce' => 'https://login.salesforce.com',
  'Sigstore' => 'https://oauth2.sigstore.dev/auth',
  'Slack' => 'https://slack.com',
  'Twitch' => 'https://id.twitch.tv/oauth2',
  'Yahoo' => 'https://api.login.yahoo.com',
  'Zoho' => 'https://accounts.zoho.com'
}.freeze

BASE64URL_MEMBERS = %w[n e d p q dp dq qi k x y pub priv x5t x5t#S256].freeze

def fetch_json(url, redirects = 3)
  uri = URI(url)
  response = Net::HTTP.start(uri.host, uri.port, use_ssl: uri.scheme == 'https', open_timeout: 10, read_timeout: 10) do |http|
    http.get(uri.request_uri, 'User-Agent' => 'jwt-interop', 'Accept' => 'application/json')
  end
  return fetch_json(URI.join(url, response['location']).to_s, redirects - 1) if response.is_a?(Net::HTTPRedirection) && redirects.positive?
  raise "HTTP #{response.code} from #{url}" unless response.is_a?(Net::HTTPSuccess)

  JSON.parse(response.body)
end

def check_key(key)
  findings = []
  BASE64URL_MEMBERS.each do |member|
    value = key[member]
    next unless value.is_a?(String)

    findings << "#{member} has padding" if value.include?('=')
    findings << "#{member} has + or /" if value.match?(%r{[+/]})
    findings << "#{member} has other characters" unless value.match?(%r{\A[A-Za-z0-9_\-+/=]*\z})
  end
  Array(key['x5c']).each_with_index do |cert, index|
    findings << "x5c[#{index}] is not standard base64" unless cert.is_a?(String) && cert.match?(%r{\A[A-Za-z0-9+/]*={0,2}\z})
  end
  findings
end

STANDARD_MEMBERS = %w[kty use key_ops alg kid x5u x5c x5t x5t#S256 n e d p q dp dq qi oth crv x y k pub priv].freeze

def b64url_decode(value)
  (value + ('=' * (-value.length % 4))).tr('-_', '+/').unpack1('m0')
end

def key_type(key)
  case key['kty']
  when 'RSA'
    bits = key['n'].is_a?(String) ? OpenSSL::BN.new(b64url_decode(key['n']), 2).num_bits : nil
    bits ? "RSA #{bits}" : 'RSA'
  when 'EC', 'OKP' then [key['kty'], key['crv']].compact.join(' ')
  when 'AKP' then [key['kty'], key['alg']].compact.join(' ')
  else key['kty'].to_s
  end
rescue StandardError
  key['kty'].to_s
end

def describe(key)
  {
    'kid' => key['kid'],
    'type' => key_type(key),
    'alg' => key['alg'],
    'use' => key['use'],
    'key_ops' => key['key_ops'],
    'members' => key.keys.sort,
    'x5c_certificates' => key['x5c'].is_a?(Array) ? key['x5c'].size : 0,
    'extra_members' => key.keys - STANDARD_MEMBERS,
    'findings' => check_key(key)
  }
end

results = ISSUERS.map do |name, issuer|
  jwks_uri = fetch_json("#{issuer}/.well-known/openid-configuration").fetch('jwks_uri')
  keys = fetch_json(jwks_uri).fetch('keys').map { |key| describe(key) }
  {
    'provider' => name,
    'issuer' => issuer,
    'jwks_uri' => jwks_uri,
    'keys' => keys.size,
    'key_details' => keys,
    'findings' => keys.flat_map { |key| key['findings'].map { |finding| "#{key['kid'] || key['type']}: #{finding}" } }
  }
rescue StandardError => e
  { 'provider' => name, 'issuer' => issuer, 'error' => "#{e.class}: #{e.message}"[0, 200] }
end

File.write(File.join(work, 'jwks.json'), JSON.pretty_generate('providers' => results))
puts "Checked #{results.size} providers, #{results.count { |result| result['error'] }} unreachable"
