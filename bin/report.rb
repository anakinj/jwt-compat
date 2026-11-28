# frozen_string_literal: true

require 'json'

work = ARGV.fetch(0, 'work')

def load_json(path)
  File.exist?(path) ? JSON.parse(File.read(path)) : nil
end

def load_all(pattern)
  Dir[pattern].sort.map { |path| JSON.parse(File.read(path)) }
end

def cell(text)
  text.to_s.gsub('|', '\|').gsub(/\s+/, ' ')
end

def header_alg(token)
  segment = token.split('.').first.to_s
  JSON.parse((segment + ('=' * (-segment.length % 4))).tr('-_', '+/').unpack1('m0'))['alg']
rescue StandardError
  nil
end

def token_issues(token, alg)
  segments = token.split('.', -1)
  issues = []
  issues << "#{segments.size} parts" unless segments.size == 3
  issues << 'padding' if segments.any? { |segment| segment.include?('=') }
  issues << '`+` or `/`' if segments.any? { |segment| segment.match?(%r{[+/]}) }
  issues << 'other characters' unless segments.all? { |segment| segment.match?(%r{\A[A-Za-z0-9_\-+/=]*\z}) }
  actual = header_alg(token)
  issues << "header says `#{actual}`" unless actual == alg
  issues
end

def state(result)
  return :missing if result.nil?
  return :unsupported if result['unsupported']

  result['ok'] ? :accepted : :rejected
end

def outcome(results, cases)
  relevant = cases.reject { |item| %i[missing unsupported].include?(state(results[item['id']])) }
  return '–' if relevant.empty?

  accepted = relevant.select { |item| state(results[item['id']]) == :accepted }
  if accepted.size == relevant.size then 'accepts'
  elsif accepted.empty? then 'rejects'
  else "accepts #{accepted.map { |item| item['alg'] }.join(', ')}"
  end
end

input = load_json(File.join(work, 'input.json')) || abort("#{work}/input.json is missing")
verify = load_json(File.join(work, 'verify.json')) || { 'tokens' => [] }
produced = load_all(File.join(work, 'produced', '*.json'))
verified = load_all(File.join(work, 'verified', '*.json'))
jwks = load_json(File.join(work, 'jwks.json'))

algorithms = input.fetch('algorithms')
cases_by_variant = input.fetch('cases').group_by { |item| item['variant'] }
consumers = verified.flat_map { |result| result.fetch('libraries').map { |library| [result.fetch('language'), library] } }

encoding_variants = {
  'padded_signature' => ['Padded signature', 'the normal token with `=` padding added to the signature'],
  'standard_alphabet_signature' => ['`+` `/` in signature', 'the normal token with `-` and `_` in the signature replaced by `+` and `/`'],
  'padded_everywhere' => ['Padding everywhere', 'base64url with padding in all three parts, signed over the padded parts. AWS Application Load Balancer issues tokens like this, and it is what `Base64.urlsafe_encode64` in Ruby and `base64.urlsafe_b64encode` in Python produce by default'],
  'standard_base64_everywhere' => ['Standard Base64 everywhere', 'standard Base64 with padding in all three parts, signed over those parts']
}
edge_variants = {
  'unknown_crit' => ['Unknown `crit`', 'an HS256 token whose `crit` header lists an extension nobody understands. RFC 7515 says it must be rejected'],
  'alg_case' => ['`alg` in other case', '`hs256` instead of `HS256`, and `ED25519` instead of `Ed25519`. Algorithm names are case-sensitive'],
  'high_s' => ['ECDSA high S', 'an ES256 signature using the larger of the two valid `s` values, which is the same signature written differently'],
  'der_signature' => ['ECDSA DER signature', 'an ES256 signature in DER encoding instead of the fixed-length `r` and `s` that RFC 7518 requires'],
  'pss_salt_zero' => ['PS256 without salt', 'a PS256 signature with an empty salt. RFC 7518 requires a salt as long as the hash'],
  'pss_salt_max' => ['PS256 longest salt', 'a PS256 signature with the longest possible salt']
}

out = []
out << '# JWT interop report'
out << ''
out << "Generated #{Time.now.utc.strftime('%Y-%m-%d %H:%M UTC')}. `–` means the library doesn't support the algorithm."
out << ''

out << '## Tokens created by each library'
out << ''
out << "Each library signed the same #{input.fetch('payloads').size} payloads with each algorithm it supports. ✅ means every token was base64url without padding and its header named the algorithm that was asked for."
out << ''
out << "| Library | Version | #{algorithms.join(' | ')} |"
out << "| --- | --- | #{algorithms.map { '---' }.join(' | ')} |"
total = 0
with_url_characters = 0
produced.each do |result|
  result.fetch('libraries').each do |library|
    cells = algorithms.map do |alg|
      if (error = library.dig('errors', alg))
        "❌ #{cell(error[0, 80])}"
      elsif (tokens = library.dig('tokens', alg))
        total += tokens.size
        with_url_characters += tokens.count { |token| token.match?(/[-_]/) }
        issues = tokens.flat_map { |token| token_issues(token, alg) }.uniq
        issues.empty? ? '✅' : "⚠️ #{issues.join(', ')}"
      else
        '–'
      end
    end
    out << "| #{result.fetch('language')}/#{library.fetch('name')} | #{library.fetch('version')} | #{cells.join(' | ')} |"
  end
end
out << ''
out << "#{with_url_characters} of #{total} tokens contain `-` or `_`, so a library using the standard alphabet would show `+` or `/`."
out << ''

out << '## Verifying a normal token'
out << ''
out << 'Each library tried to verify a correctly written token for each algorithm.'
out << ''
out << "| Library | #{algorithms.join(' | ')} |"
out << "| --- | #{algorithms.map { '---' }.join(' | ')} |"
consumers.each do |language, library|
  cells = algorithms.map do |alg|
    case state(library.fetch('results')["case #{alg} canonical"])
    when :accepted then '✅'
    when :rejected then '❌'
    else '–'
    end
  end
  out << "| #{language}/#{library.fetch('name')} | #{cells.join(' | ')} |"
end
out << ''

[
  ['Tokens with other encodings', 'Each library tried to verify a token written in another encoding. Every token carries a valid signature over its parts exactly as written, for HS256, RS256 and ES256.', encoding_variants],
  ['Other edge cases', 'Each library tried to verify tokens that bend other rules. Every token carries a valid signature.', edge_variants]
].each do |title, intro, variants|
  out << "## #{title}"
  out << ''
  out << intro
  out << ''
  variants.each_value { |(name, description)| out << "- **#{name}:** #{description}." }
  out << ''
  out << "| Library | #{variants.values.map(&:first).join(' | ')} |"
  out << "| --- | #{variants.map { '---' }.join(' | ')} |"
  rejections = []
  consumers.each do |language, library|
    results = library.fetch('results')
    cells = variants.keys.map do |variant|
      cases = cases_by_variant.fetch(variant, [])
      cases.each do |item|
        result = results[item['id']]
        rejections << ["#{language}/#{library.fetch('name')}", variant, item['alg'], result['error'].to_s[0, 160]] if state(result) == :rejected
      end
      outcome(results, cases)
    end
    out << "| #{language}/#{library.fetch('name')} | #{cells.join(' | ')} |"
  end
  out << ''
  next if rejections.empty?

  out << '<details><summary>Errors for rejected tokens</summary>'
  out << ''
  out << '| Library | Token | Algorithms | Error |'
  out << '| --- | --- | --- | --- |'
  rejections.group_by { |name, variant, _, error| [name, variant, error] }.each do |(name, variant, error), rows|
    out << "| #{name} | #{variants.fetch(variant).first} | #{rows.map { |row| row[2] }.join(', ')} | #{cell(error)} |"
  end
  out << ''
  out << '</details>'
  out << ''
end

out << '## Tokens from other libraries'
out << ''
library_tokens = verify.fetch('tokens').select { |token| token['source'] == 'library' }
out << "Each library tried to verify the tokens created by the libraries above, #{library_tokens.size} in all, for the algorithms it supports."
out << ''
out << '| Library | Verified | Failed for |'
out << '| --- | --- | --- |'
failures = []
consumers.each do |language, library|
  results = library.fetch('results')
  supported = library_tokens.reject { |token| %i[missing unsupported].include?(state(results[token['id']])) }
  failed = supported.reject { |token| state(results[token['id']]) == :accepted }
  failed.each { |token| failures << ["#{language}/#{library.fetch('name')}", token, results.dig(token['id'], 'error').to_s[0, 160]] }
  failed_for = failed.map { |token| "#{token['producer']} #{token['alg']}" }.uniq
  out << "| #{language}/#{library.fetch('name')} | #{supported.size - failed.size} of #{supported.size} | #{failed_for.empty? ? '–' : cell(failed_for.join(', '))} |"
end
out << ''
unless failures.empty?
  out << '<details><summary>Errors for tokens from other libraries</summary>'
  out << ''
  out << '| Library | Algorithm | Error | Tokens from |'
  out << '| --- | --- | --- | --- |'
  failures.group_by { |name, token, error| [name, token['alg'], error] }.each do |(name, alg, error), rows|
    out << "| #{name} | #{alg} | #{cell(error)} | #{rows.map { |row| row[1]['producer'] }.uniq.join(', ')} |"
  end
  out << ''
  out << '</details>'
  out << ''
end

if jwks
  out << '## JWKS from identity providers'
  out << ''
  out << 'The keys each provider publishes, found through its OpenID Connect discovery document.'
  out << ''
  out << '- **Key types:** the key type with its size or curve. ⚠️ marks RSA keys shorter than 2048 bits.'
  out << '- **`alg` and `use`:** the values set on the keys. Without `alg`, a library has to pick the algorithm from the token or its own settings.'
  out << '- **Certificates:** `x5c` holds the certificate chain, and `x5t` and `x5t#S256` are certificate thumbprints.'
  out << '- **Other members:** members that are not defined in RFC 7517 or RFC 7518.'
  out << '- **Encoding:** base64url members (`n`, `e`, `x`, `y`, `k`, `x5t` and so on) were checked for padding and the standard alphabet. `x5c` uses standard Base64 by design and was only checked for being valid.'
  out << ''
  out << '| Provider | Keys | Key types | `alg` | `use` | Certificates | Other members | Encoding |'
  out << '| --- | --- | --- | --- | --- | --- | --- | --- |'
  tally = lambda do |values|
    values.tally.map { |value, count| count > 1 ? "#{value} ×#{count}" : value.to_s }.join(', ')
  end
  jwks.fetch('providers').each do |provider|
    if provider['error']
      out << "| #{provider['provider']} | – | – | – | – | – | – | ❓ #{cell(provider['error'])} |"
      next
    end
    keys = provider.fetch('key_details', [])
    types = keys.map do |key|
      bits = key['type'][/\ARSA (\d+)\z/, 1]
      bits && bits.to_i < 2048 ? "#{key['type']} ⚠️" : key['type']
    end
    certificates = %w[x5c x5t x5t#S256].filter_map do |member|
      count = keys.count { |key| key['members'].include?(member) }
      "`#{member}` ×#{count}" if count.positive?
    end
    extra = keys.flat_map { |key| key['extra_members'] }
    extra += ['key_ops'] if keys.any? { |key| key['key_ops'] }
    findings = provider['findings']
    encoding = findings.empty? ? '✅' : "⚠️ #{cell(findings.first(3).join('; '))}#{findings.size > 3 ? " and #{findings.size - 3} more" : ''}"
    out << "| [#{provider['provider']}](#{provider['jwks_uri']}) | #{keys.size} | #{tally.call(types)} | " \
           "#{tally.call(keys.map { |key| key['alg'] || 'not set' })} | #{tally.call(keys.map { |key| key['use'] || 'not set' })} | " \
           "#{certificates.empty? ? '–' : certificates.join(', ')} | #{extra.empty? ? '–' : extra.uniq.map { |member| "`#{member}`" }.join(', ')} | #{encoding} |"
  end
  out << ''
end

puts out.join("\n")
