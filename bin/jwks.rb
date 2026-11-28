# frozen_string_literal: true

require 'json'
require 'net/http'
require 'uri'
require 'fileutils'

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

BASE64URL_MEMBERS = %w[n e d p q dp dq qi k x y x5t x5t#S256].freeze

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

results = ISSUERS.map do |name, issuer|
  jwks_uri = fetch_json("#{issuer}/.well-known/openid-configuration").fetch('jwks_uri')
  keys = fetch_json(jwks_uri).fetch('keys')
  {
    'provider' => name,
    'issuer' => issuer,
    'jwks_uri' => jwks_uri,
    'keys' => keys.size,
    'key_types' => keys.map { |key| key['kty'] }.tally,
    'findings' => keys.flat_map { |key| check_key(key).map { |finding| "#{key['kid'] || key['kty']}: #{finding}" } }
  }
rescue StandardError => e
  { 'provider' => name, 'issuer' => issuer, 'error' => "#{e.class}: #{e.message}"[0, 200] }
end

File.write(File.join(work, 'jwks.json'), JSON.pretty_generate('providers' => results))
puts "Checked #{results.size} providers, #{results.count { |result| result['error'] }} unreachable"
