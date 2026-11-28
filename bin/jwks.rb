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
  'Auth0 samples tenant' => 'https://samples.auth0.com',
  'BankID Norway' => 'https://auth.bankid.no/auth/realms/prod',
  'Bitbucket Pipelines' => 'https://api.bitbucket.org/2.0/workspaces/atlassian/pipelines-config/identity/oidc',
  'Buildkite' => 'https://agent.buildkite.com',
  'CILogon' => 'https://cilogon.org',
  'ClassLink' => 'https://launchpad.classlink.com',
  'Clever' => 'https://clever.com',
  'Coinbase' => 'https://login.coinbase.com',
  'Connect2id demo' => 'https://demo.c2id.com',
  'Curity demo' => 'https://login-demo.curity.io/oauth/v2/oauth-anonymous',
  'Discord' => 'https://discord.com',
  'Dropbox' => 'https://www.dropbox.com',
  'Duende IdentityServer demo' => 'https://demo.duendesoftware.com',
  'EGI Check-in' => 'https://aai.egi.eu/auth/realms/egi',
  'Epic Games' => 'https://api.epicgames.dev/epic/oauth/v1',
  'Facebook' => 'https://www.facebook.com',
  'FranceConnect' => 'https://oidc.franceconnect.gouv.fr/api/v2',
  'GitHub Actions' => 'https://token.actions.githubusercontent.com',
  'GitLab' => 'https://gitlab.com',
  'GOV.UK One Login' => 'https://oidc.account.gov.uk',
  'Google' => 'https://accounts.google.com',
  'HCP Terraform' => 'https://app.terraform.io',
  'Huawei' => 'https://oauth-login.cloud.huawei.com',
  'Hugging Face' => 'https://huggingface.co',
  'ID-porten' => 'https://idporten.no',
  'Intuit' => 'https://oauth.platform.intuit.com/op/v1',
  'itsme' => 'https://idp.prd.itsme.services/v2',
  'JumpCloud' => 'https://oauth.id.jumpcloud.com',
  'Kakao' => 'https://kauth.kakao.com',
  'LINE' => 'https://access.line.me',
  'LinkedIn' => 'https://www.linkedin.com/oauth',
  'Login.gov' => 'https://secure.login.gov',
  'Microsoft Entra ID' => 'https://login.microsoftonline.com/common/v2.0',
  'Microsoft account' => 'https://login.live.com',
  'Naver' => 'https://nid.naver.com',
  'Okta' => 'https://login.okta.com',
  'ORCID' => 'https://orcid.org',
  'PayPal' => 'https://www.paypal.com',
  'Roblox' => 'https://apis.roblox.com/oauth',
  'Salesforce' => 'https://login.salesforce.com',
  'Shopify' => 'https://accounts.shopify.com',
  'Sigstore' => 'https://oauth2.sigstore.dev/auth',
  'Singpass' => 'https://id.singpass.gov.sg',
  'Slack' => 'https://slack.com',
  'Spotify' => 'https://accounts.spotify.com',
  'TARA (Estonia)' => 'https://tara.ria.ee',
  'Telegram' => 'https://oauth.telegram.org',
  'Twitch' => 'https://id.twitch.tv/oauth2',
  'Webex' => 'https://idbroker.webex.com/idb',
  'Xero' => 'https://identity.xero.com',
  'Yahoo' => 'https://api.login.yahoo.com',
  'Yahoo Japan' => 'https://auth.login.yahoo.co.jp/yconnect/v2',
  'Zoho' => 'https://accounts.zoho.com',
  'Zoom' => 'https://zoom.us'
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

CURVE_ALGORITHMS = {
  'P-256' => 'ES256', 'P-384' => 'ES384', 'P-521' => 'ES512', 'secp256k1' => 'ES256K',
  'Ed25519' => 'EdDSA', 'Ed448' => 'EdDSA', 'X25519' => 'ECDH-ES', 'X448' => 'ECDH-ES'
}.freeze

def algorithm_hint(key)
  return key['alg'] if key['alg'].is_a?(String)

  key['kty'] == 'RSA' ? 'RS256' : CURVE_ALGORITHMS[key['crv']]
end

keysets = []
results = ISSUERS.map do |name, issuer|
  jwks_uri = fetch_json("#{issuer}/.well-known/openid-configuration").fetch('jwks_uri')
  jwks = fetch_json(jwks_uri)
  keys = jwks.fetch('keys').map { |key| describe(key) }
  keysets << { 'provider' => name, 'jwks' => jwks, 'algorithms' => jwks.fetch('keys').map { |key| algorithm_hint(key) } }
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
File.write(File.join(work, 'keysets.json'), JSON.pretty_generate('providers' => keysets))
puts "Checked #{results.size} providers, #{results.count { |result| result['error'] }} unreachable"
