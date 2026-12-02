# frozen_string_literal: true

require 'json'
require_relative '../lib/interop/libraries'
require_relative '../lib/interop/results'

results = JSON.parse(File.read(ARGV.fetch(0, 'work/results.json')))

def cell(text)
  text.to_s.gsub('|', '\|').gsub(/\s+/, ' ')
end

def library(id)
  url = Interop::LIBRARY_URLS[id]
  url ? "[#{id}](#{url})" : id
end

def why(text, rfc = nil)
  label, url = Interop::Results::RFC[rfc] if rfc
  "> **Why:** #{text}#{url ? " [#{label}](#{url})" : ''}"
end

def tally(counts)
  counts.map { |value, count| count > 1 ? "#{value} ×#{count}" : value.to_s }.join(', ')
end

def outcome(outcomes, cases)
  relevant = cases.reject { |item| %w[missing unsupported].include?(outcomes.dig(item['id'], 'status') || 'missing') }
  return '–' if relevant.empty?

  accepted = relevant.select { |item| outcomes.dig(item['id'], 'status') == 'accepted' }
  if accepted.size == relevant.size then '✅'
  elsif accepted.empty? then '❌'
  else "⚠️ #{accepted.map { |item| item['alg'] }.join(', ')}"
  end
end

algorithms = results.fetch('algorithms')
variants = results.fetch('variants')
cases_by_variant = results.fetch('cases').group_by { |item| item['variant'] }
versions = results.fetch('libraries').to_h { |library| [library['id'], [library['version'], library['released']].compact.join(' · ')] }

out = []
out << '# JWT interop report'
out << ''
out << "Generated #{results.fetch('generated_at')}. ✅ accepted or worked, ❌ rejected or failed, ⚠️ only for some algorithms, – not supported."
out << ''

out << '## Tokens created by each library'
out << ''
out << 'Each library signed the same payloads with each algorithm it supports. ✅ means every token was base64url without padding and its header named the algorithm that was asked for.'
out << ''
out << why('A token that is padded, uses the standard alphabet, or names another algorithm is rejected by libraries that follow the RFC.', 'base64url')
out << ''
out << "| Library | Version | #{algorithms.join(' | ')} |"
out << "| --- | --- | #{algorithms.map { '---' }.join(' | ')} |"
results.fetch('produced').each do |id, by_algorithm|
  cells = algorithms.map do |alg|
    entry = by_algorithm[alg] || { 'status' => 'unsupported' }
    case entry['status']
    when 'ok' then '✅'
    when 'issues' then "⚠️ #{entry['issues'].join(', ')}"
    when 'error' then "❌ #{cell(entry['error'][0, 80])}"
    else '–'
    end
  end
  out << "| #{library(id)} | #{versions[id]} | #{cells.join(' | ')} |"
end
stats = results.fetch('token_stats')
out << ''
out << "#{stats['with_url_characters']} of #{stats['total']} tokens contain `-` or `_`, so a library using the standard alphabet would show `+` or `/`."
out << ''

out << '## Verifying a normal token'
out << ''
out << 'Each library tried to verify a correctly written token for each algorithm.'
out << ''
out << why('Every library has to accept a token written the way the RFC says. ML-DSA comes from RFC 9964, and `Ed25519` from RFC 9864.', 'compact')
out << ''
out << "| Library | #{algorithms.join(' | ')} |"
out << "| --- | #{algorithms.map { '---' }.join(' | ')} |"
results.fetch('verified').each do |id, outcomes|
  cells = algorithms.map do |alg|
    { 'accepted' => '✅', 'rejected' => '❌' }.fetch(outcomes.dig("case #{alg} canonical", 'status'), '–')
  end
  out << "| #{library(id)} | #{cells.join(' | ')} |"
end
out << ''

[
  ['attack', 'Known attacks', 'Each library tried to verify tokens forged in ways that have broken JWT libraries before. Every one must be rejected, so here ✅ means the library accepted a forgery.'],
  ['encoding', 'Tokens with other encodings', 'Each library tried to verify a token written in another way. Every token carries a valid signature over its parts exactly as written, for HS256, RS256 and ES256.'],
  ['edge', 'Other edge cases', 'Each library tried to verify tokens that bend the rules for headers and claims. Every token carries a valid signature.'],
  ['signature', 'Unusual signatures', 'Each library tried to verify ECDSA, RSA and PSS signatures written in unusual ways.']
].each do |group, title, intro|
  group_variants = variants.select { |_, variant| variant['group'] == group }
  next if group_variants.empty?

  out << "## #{title}"
  out << ''
  out << intro
  out << ''
  group_variants.each do |key, variant|
    definition = variant['why'] ? variant : variant.merge(Interop::Results.why(key))
    reference = definition['reference'] ? " [#{definition.dig('reference', 'label')}](#{definition.dig('reference', 'url')})" : ''
    out << "- **#{variant['title']}:** #{variant['description']}.#{definition['why'] ? " *Why:* #{definition['why']}#{reference}" : ''}"
  end
  out << ''
  out << "| Library | #{group_variants.values.map { |variant| variant['title'] }.join(' | ')} |"
  out << "| --- | #{group_variants.map { '---' }.join(' | ')} |"
  rejections = []
  results.fetch('verified').each do |id, outcomes|
    cells = group_variants.keys.map do |variant|
      cases = cases_by_variant.fetch(variant, [])
      cases.each do |item|
        entry = outcomes[item['id']]
        rejections << [id, variant, item['alg'], entry['error'].to_s[0, 160]] if entry && entry['status'] == 'rejected'
      end
      outcome(outcomes, cases)
    end
    out << "| #{library(id)} | #{cells.join(' | ')} |"
  end
  out << ''
  next if rejections.empty?

  out << '<details><summary>Errors for rejected tokens</summary>'
  out << ''
  out << '| Library | Token | Algorithms | Error |'
  out << '| --- | --- | --- | --- |'
  rejections.group_by { |id, variant, _, error| [id, variant, error] }.each do |(id, variant, error), rows|
    out << "| #{id} | #{variants.dig(variant, 'title')} | #{rows.map { |row| row[2] }.join(', ')} | #{cell(error)} |"
  end
  out << ''
  out << '</details>'
  out << ''
end

duplicate_variants = variants.select { |_, variant| variant['group'] == 'duplicates' }
unless duplicate_variants.empty?
  words = { 'rejects' => '❌ rejects', 'last' => '✅ last value', 'first' => '⚠️ first value', 'both' => '⚠️ accepts both',
            'unchecked' => '– no `exp` check', 'unsupported' => '–' }
  out << '## Repeated names'
  out << ''
  out << 'Each library tried HS256 tokens that repeat a header parameter or a claim. One copy is valid and the other is wrong, so the result shows which copy the library used.'
  out << ''
  header_label, header_url = Interop::Results::RFC.fetch('header_names')
  claim_label, claim_url = Interop::Results::RFC.fetch('claim_names')
  out << "> **Why:** #{Interop::Results::DUPLICATE_WHY} [#{header_label}](#{header_url}), [#{claim_label}](#{claim_url})"
  out << ''
  duplicate_variants.each { |_, variant| out << "- **#{variant['title']}:** #{variant['description']}." }
  out << ''
  out << '| Library | Header: two `alg` | Payload: two `exp` |'
  out << '| --- | --- | --- |'
  results.fetch('verified').each do |id, outcomes|
    cells = %w[header payload].map { |part| words.fetch(Interop::Results.duplicate_handling(outcomes, cases_by_variant, part)) }
    out << "| #{library(id)} | #{cells.join(' | ')} |"
  end
  out << ''
end

nested_variants = variants.select { |_, variant| variant['group'] == 'nested' }
unless nested_variants.empty?
  words = { 'verifies' => '✅ verifies both layers', 'rejects' => '❌ not supported', 'skips_signature' => '⚠️ skips inner signature',
            'unsigned_inner' => '⚠️ unsigned inner token', 'opaque' => '⚠️ any payload', 'unsupported' => '–' }
  out << '## Nested tokens'
  out << ''
  out << 'Each library tried, with its normal decode call, HS256 tokens that carry another HS256 token as their payload.'
  out << ''
  out << why(Interop::Results::NESTED_WHY, 'nested')
  out << ''
  nested_variants.each { |_, variant| out << "- **#{variant['title']}:** #{variant['description']}." }
  out << ''
  out << '| Library | Nested token | Payload not JSON |'
  out << '| --- | --- | --- |'
  results.fetch('verified').each do |id, outcomes|
    handling = words.fetch(Interop::Results.nested_handling(outcomes, cases_by_variant))
    out << "| #{library(id)} | #{handling} | #{outcome(outcomes, cases_by_variant.fetch('opaque_payload', []))} |"
  end
  out << ''
end

out << '## Tokens from other libraries'
out << ''
out << 'Each library tried to verify a sample of the tokens created by the libraries above, for the algorithms it supports.'
out << ''
out << why('A token from one library has to verify in another. This is what breaks when a library writes or reads tokens differently.')
out << ''
out << '| Library | Verified | Failed for |'
out << '| --- | --- | --- |'
failures = []
results.fetch('cross').each do |id, summary|
  summary['failures'].each { |failure| failures << [id, failure] }
  failed_for = summary['failures'].map { |failure| "#{failure['producer']} #{failure['alg']}" }.uniq
  out << "| #{library(id)} | #{summary['failures'].empty? ? '✅' : '⚠️'} #{summary['verified']} of #{summary['total']} | #{failed_for.empty? ? '–' : cell(failed_for.join(', '))} |"
end
out << ''
unless failures.empty?
  out << '<details><summary>Errors for tokens from other libraries</summary>'
  out << ''
  out << '| Library | Algorithm | Error | Tokens from |'
  out << '| --- | --- | --- | --- |'
  failures.group_by { |id, failure| [id, failure['alg'], failure['error']] }.each do |(id, alg, error), rows|
    out << "| #{id} | #{alg} | #{cell(error)} | #{rows.map { |row| row[1]['producer'] }.uniq.join(', ')} |"
  end
  out << ''
  out << '</details>'
  out << ''
end

keys = results['keys']
github = results['github_token']
if keys || github
  keys ||= { 'providers' => {}, 'libraries' => {} }
  github ||= { 'token' => { 'error' => 'Not checked in this run' }, 'libraries' => {} }
  providers = keys['providers']
  token = github['token']
  out << '## Real keys and tokens'
  out << ''
  out << if token['error']
           "No GitHub token in this run: #{token['error']}."
         else
           "A GitHub Actions token issued during this run (#{token['alg']}, valid for #{token['lifetime']} seconds) was verified by each " \
             'library against the JWKS GitHub publishes, checking the issuer and audience where the library can. Libraries without ' \
             'JWK support were given the key as a PEM.'
         end
  out << ''
  out << "Each library that reads JWKs also loaded the key sets of all #{providers.size} identity providers, and each key in them on its own. " \
         'Encryption keys, RSA keys shorter than 2048 bits, and curves a library does not support can fail on their own. A whole set should still load.'
  out << ''
  out << why('Implementations should ignore keys they do not understand instead of rejecting the whole set. A library that fails on ' \
             'one unusual key cannot verify any token from that provider.', 'jwk_set')
  out << ''
  out << '| Library | GitHub token | Key sets loaded | Keys loaded | Sets that failed |'
  out << '| --- | --- | --- | --- | --- |'
  failed_keys = Hash.new { |hash, key| hash[key] = [] }
  (keys['libraries'].keys + github['libraries'].keys).uniq.sort.each do |id|
    token_cell = { 'accepted' => '✅', 'rejected' => "❌ #{cell(github.dig('libraries', id, 'error').to_s[0, 80])}" }
                 .fetch(github.dig('libraries', id, 'status'), '–')
    library_keys = keys['libraries'][id]
    unless library_keys && library_keys['status'] == 'supported'
      out << "| #{library(id)} | #{token_cell} | – | – | – |"
      next
    end
    sets = library_keys['sets']
    sets.each { |name, set| set['failed'].each { |key| failed_keys[[name, key['index']]] << [id, key['error']] } }
    failed = sets.select { |_, set| set['status'] == 'failed' }
    set_cell = if sets.values.all? { |set| set['status'] == 'unsupported' } then '–'
               else "#{failed.empty? ? '✅' : '❌'} #{sets.size - failed.size} of #{sets.size}"
               end
    signing = sets.sum { |name, set| set['failed'].count { |key| providers.dig(name, key['index'], 'role') == 'signing' } }
    loaded = "#{signing.zero? ? '✅' : '⚠️'} #{sets.values.sum { |set| set['loaded'] }} of #{sets.values.sum { |set| set['keys'] }}"
    out << "| #{library(id)} | #{token_cell} | #{set_cell} | #{loaded} | #{failed.empty? ? '–' : cell(failed.keys.join(', '))} |"
  end
  out << ''
  unless failed_keys.empty?
    out << "<details><summary>Keys that some libraries could not load (#{failed_keys.size})</summary>"
    out << ''
    out << '| Provider | Key | Type | Could not load it |'
    out << '| --- | --- | --- | --- |'
    failed_keys.sort_by { |(name, index), _| [name.downcase, index] }.each do |(name, index), by|
      key = providers.dig(name, index) || {}
      label = [key['type'], key['alg'], key['use'] && "use #{key['use']}"].compact.join(' · ')
      out << "| #{name} | #{key['kid'] ? "`#{key['kid'].to_s[0, 24]}`" : "key #{index + 1}"} | #{label} | " \
             "#{cell(by.map { |id, error| "#{id} (#{error.to_s[0, 60]})" }.join('; '))} |"
    end
    out << ''
    out << '</details>'
    out << ''
  end
end

jwks = results.fetch('jwks')
unless jwks.empty?
  out << '## JWKS from identity providers'
  out << ''
  out << 'The keys each provider publishes, found through its OpenID Connect discovery document.'
  out << ''
  out << '- **Key types:** the key type with its size or curve. ⚠️ marks RSA keys shorter than 2048 bits.'
  out << '- **`alg` and `use`:** the values set on the keys. Without `alg`, a library has to pick the algorithm from the token or its own settings.'
  out << '- **Certificates:** `x5c` holds the certificate chain, and `x5t` and `x5t#S256` are certificate thumbprints.'
  out << '- **Other members:** members that are not defined in RFC 7517 or RFC 7518.'
  out << ''
  out << why('RSA keys for RS256 and PS256 must be at least 2048 bits. A key without `alg` lets the token pick the algorithm, which is how ' \
             'algorithm confusion attacks start.', 'rsa_size')
  out << '- **Encoding:** base64url members (`n`, `e`, `x`, `y`, `k`, `x5t` and so on) were checked for padding and the standard alphabet. `x5c` uses standard Base64 by design and was only checked for being valid.'
  out << ''
  out << '| Provider | Keys | Key types | `alg` | `use` | Certificates | Other members | Encoding |'
  out << '| --- | --- | --- | --- | --- | --- | --- | --- |'
  jwks.each do |provider|
    if provider['error']
      out << "| #{provider['provider']} | – | – | – | – | – | – | ❓ #{cell(provider['error'])} |"
      next
    end
    types = provider['types'].to_h { |type, count| [(bits = type[/\ARSA (\d+)\z/, 1]) && bits.to_i < 2048 ? "#{type} ⚠️" : type, count] }
    certificates = provider['certificates'].map { |member, count| "`#{member}` ×#{count}" }
    extra = provider['extra_members'].map { |member| "`#{member}`" }
    findings = provider['findings']
    encoding = findings.empty? ? '✅' : "⚠️ #{cell(findings.first(3).join('; '))}#{findings.size > 3 ? " and #{findings.size - 3} more" : ''}"
    out << "| [#{provider['provider']}](#{provider['jwks_uri']}) | #{provider['keys']} | #{tally(types)} | #{tally(provider['alg'])} | " \
           "#{tally(provider['use'])} | #{certificates.empty? ? '–' : certificates.join(', ')} | #{extra.empty? ? '–' : extra.join(', ')} | #{encoding} |"
  end
  out << ''
end

puts out.join("\n")
