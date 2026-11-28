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

def encoding_issues(token)
  segments = token.split('.', -1)
  issues = []
  issues << "#{segments.size} parts" unless segments.size == 3
  issues << 'padding' if segments.any? { |segment| segment.include?('=') }
  issues << '`+` or `/`' if segments.any? { |segment| segment.match?(%r{[+/]}) }
  issues << 'other characters' unless segments.all? { |segment| segment.match?(%r{\A[A-Za-z0-9_\-+/=]*\z}) }
  issues
end

input = load_json(File.join(work, 'input.json')) || abort("#{work}/input.json is missing")
verify = load_json(File.join(work, 'verify.json')) || { 'tokens' => [] }
produced = load_all(File.join(work, 'produced', '*.json'))
verified = load_all(File.join(work, 'verified', '*.json'))
jwks = load_json(File.join(work, 'jwks.json'))

algorithms = input.fetch('algorithms')
variants = {
  'canonical' => ['Normal token', 'base64url without padding, as RFC 7515 requires'],
  'padded_signature' => ['Padded signature', 'the normal token with `=` padding added to the signature'],
  'standard_alphabet_signature' => ['`+` `/` in signature', 'the normal token with `-` and `_` in the signature replaced by `+` and `/`'],
  'padded_everywhere' => ['Padding everywhere', 'base64url with padding in all three parts, signed over the padded parts. AWS Application Load Balancer issues tokens like this, and it is what `Base64.urlsafe_encode64` in Ruby and `base64.urlsafe_b64encode` in Python produce by default'],
  'standard_base64_everywhere' => ['Standard Base64 everywhere', 'standard Base64 with padding in all three parts, signed over those parts']
}
consumers = verified.flat_map { |result| result.fetch('libraries').map { |library| [result.fetch('language'), library] } }

out = []
out << '# JWT interop report'
out << ''
out << "Generated #{Time.now.utc.strftime('%Y-%m-%d %H:%M UTC')}."
out << ''

out << '## Tokens created by each library'
out << ''
out << "Each library signed the same #{input.fetch('payloads').size} payloads with each algorithm. ✅ means every token was base64url without padding."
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
        issues = tokens.flat_map { |token| encoding_issues(token) }.uniq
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

out << '## Tokens with other encodings'
out << ''
out << 'Each library tried to verify the same token written in different ways. Every token carries a valid signature over its parts exactly as written.'
out << ''
variants.each_value { |(title, description)| out << "- **#{title}:** #{description}." }
out << ''
out << "| Library | Version | #{variants.values.map(&:first).join(' | ')} |"
out << "| --- | --- | #{variants.map { '---' }.join(' | ')} |"
rejections = []
consumers.each do |language, library|
  results = library.fetch('results')
  cells = variants.keys.map do |variant|
    accepted = algorithms.select { |alg| results.dig("case #{alg} #{variant}", 'ok') }
    algorithms.each do |alg|
      result = results["case #{alg} #{variant}"]
      rejections << [language, library.fetch('name'), alg, variant, result['error']] if result && !result['ok']
    end
    if accepted.size == algorithms.size then 'accepts'
    elsif accepted.empty? then 'rejects'
    else "accepts #{accepted.join(', ')}"
    end
  end
  out << "| #{language}/#{library.fetch('name')} | #{library.fetch('version')} | #{cells.join(' | ')} |"
end
out << ''
unless rejections.empty?
  out << '<details><summary>Errors for rejected tokens</summary>'
  out << ''
  out << '| Library | Token | Algorithms | Error |'
  out << '| --- | --- | --- | --- |'
  rejections.group_by { |language, name, _, variant, error| [language, name, variant, error.to_s[0, 160]] }.each do |(language, name, variant, error), rows|
    out << "| #{language}/#{name} | #{variants.fetch(variant).first} | #{rows.map { |row| row[2] }.join(', ')} | #{cell(error)} |"
  end
  out << ''
  out << '</details>'
  out << ''
end

out << '## Tokens from other libraries'
out << ''
library_tokens = verify.fetch('tokens').select { |token| token['source'] == 'library' }
out << "Each library tried to verify #{library_tokens.size} tokens created by the libraries above."
out << ''
out << '| Library | Verified | Failed for |'
out << '| --- | --- | --- |'
failures = []
consumers.each do |language, library|
  results = library.fetch('results')
  ok = library_tokens.count { |token| results.dig(token['id'], 'ok') }
  failed = library_tokens.reject { |token| results.dig(token['id'], 'ok') }
  failed.each { |token| failures << [language, library.fetch('name'), token, results.dig(token['id'], 'error')] }
  failed_for = failed.map { |token| "#{token['producer']} #{token['alg']}" }.uniq
  out << "| #{language}/#{library.fetch('name')} | #{ok} of #{library_tokens.size} | #{failed_for.empty? ? '–' : cell(failed_for.join(', '))} |"
end
out << ''
unless failures.empty?
  out << '<details><summary>Errors for tokens from other libraries</summary>'
  out << ''
  out << '| Library | Algorithm | Error | Tokens from |'
  out << '| --- | --- | --- | --- |'
  failures.group_by { |language, name, token, error| [language, name, token['alg'], error.to_s[0, 160]] }.each do |(language, name, alg, error), rows|
    out << "| #{language}/#{name} | #{alg} | #{cell(error)} | #{rows.map { |row| row[2]['producer'] }.uniq.join(', ')} |"
  end
  out << ''
  out << '</details>'
  out << ''
end

if jwks
  out << '## JWKS from identity providers'
  out << ''
  out << 'Base64url members (`n`, `e`, `x`, `y`, `k`, `x5t` and so on) were checked for padding and the standard alphabet. `x5c` uses standard Base64 by design and was only checked for being valid.'
  out << ''
  out << '| Provider | Keys | Result |'
  out << '| --- | --- | --- |'
  jwks.fetch('providers').each do |provider|
    if provider['error']
      out << "| #{provider['provider']} | – | ❓ #{cell(provider['error'])} |"
    else
      findings = provider['findings']
      result = findings.empty? ? '✅' : "⚠️ #{cell(findings.first(5).join('; '))}#{findings.size > 5 ? " and #{findings.size - 5} more" : ''}"
      out << "| [#{provider['provider']}](#{provider['jwks_uri']}) | #{provider['keys']} | #{result} |"
    end
  end
  out << ''
end

puts out.join("\n")
