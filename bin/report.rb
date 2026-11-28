# frozen_string_literal: true

require 'json'
require_relative '../lib/interop/libraries'

results = JSON.parse(File.read(ARGV.fetch(0, 'work/results.json')))

def cell(text)
  text.to_s.gsub('|', '\|').gsub(/\s+/, ' ')
end

def library(id)
  url = Interop::LIBRARY_URLS[id]
  url ? "[#{id}](#{url})" : id
end

def tally(counts)
  counts.map { |value, count| count > 1 ? "#{value} ×#{count}" : value.to_s }.join(', ')
end

def outcome(outcomes, cases)
  relevant = cases.reject { |item| %w[missing unsupported].include?(outcomes.dig(item['id'], 'status') || 'missing') }
  return '–' if relevant.empty?

  accepted = relevant.select { |item| outcomes.dig(item['id'], 'status') == 'accepted' }
  if accepted.size == relevant.size then 'accepts'
  elsif accepted.empty? then 'rejects'
  else "accepts #{accepted.map { |item| item['alg'] }.join(', ')}"
  end
end

algorithms = results.fetch('algorithms')
variants = results.fetch('variants')
cases_by_variant = results.fetch('cases').group_by { |item| item['variant'] }
versions = results.fetch('libraries').to_h { |library| [library['id'], library['version']] }

out = []
out << '# JWT interop report'
out << ''
out << "Generated #{results.fetch('generated_at')}. `–` means the library doesn't support the algorithm."
out << ''

out << '## Tokens created by each library'
out << ''
out << 'Each library signed the same payloads with each algorithm it supports. ✅ means every token was base64url without padding and its header named the algorithm that was asked for.'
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
  ['encoding', 'Tokens with other encodings', 'Each library tried to verify a token written in another encoding. Every token carries a valid signature over its parts exactly as written, for HS256, RS256 and ES256.'],
  ['edge', 'Other edge cases', 'Each library tried to verify tokens that bend other rules. Every token carries a valid signature.']
].each do |group, title, intro|
  group_variants = variants.select { |_, variant| variant['group'] == group }
  out << "## #{title}"
  out << ''
  out << intro
  out << ''
  group_variants.each_value { |variant| out << "- **#{variant['title']}:** #{variant['description']}." }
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

out << '## Tokens from other libraries'
out << ''
out << 'Each library tried to verify a sample of the tokens created by the libraries above, for the algorithms it supports.'
out << ''
out << '| Library | Verified | Failed for |'
out << '| --- | --- | --- |'
failures = []
results.fetch('cross').each do |id, summary|
  summary['failures'].each { |failure| failures << [id, failure] }
  failed_for = summary['failures'].map { |failure| "#{failure['producer']} #{failure['alg']}" }.uniq
  out << "| #{library(id)} | #{summary['verified']} of #{summary['total']} | #{failed_for.empty? ? '–' : cell(failed_for.join(', '))} |"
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
