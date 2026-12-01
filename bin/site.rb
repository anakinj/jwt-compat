# frozen_string_literal: true

require 'cgi'
require 'json'
require 'fileutils'
require 'time'
require_relative '../lib/interop/changes'
require_relative '../lib/interop/libraries'
require_relative '../lib/interop/releases'
require_relative '../lib/interop/results'

history = ARGV.fetch(0, 'history')
output = ARGV.fetch(1, '_site')
REPOSITORY = ENV.fetch('GITHUB_REPOSITORY', 'anakinj/jwt-interop')
DOMAIN = ENV.fetch('SITE_DOMAIN', nil)

runs = Dir[File.join(history, 'runs', '*.json')].map { |path| JSON.parse(File.read(path)) }
                                                .select { |run| run['schema'] == 1 }
                                                .sort_by { |run| run['generated_at'] }
abort "No runs found in #{history}/runs" if runs.empty?

release_dates = Hash.new { |cache, (id, version)| cache[[id, version]] = Interop::Releases.date(id, version) }
runs.each do |run|
  run.fetch('libraries').each { |library| library['released'] ||= release_dates[[library['id'], library['version']]] }
end

def h(text)
  CGI.escapeHTML(text.to_s)
end

def inline(text)
  h(text).gsub(/`([^`]+)`/) { "<code>#{Regexp.last_match(1)}</code>" }
end

def date(run)
  Time.iso8601(run['generated_at']).utc.strftime('%Y-%m-%d %H:%M UTC')
end

def tally(counts)
  counts.map { |value, count| count > 1 ? "#{value} ×#{count}" : value.to_s }.join(', ')
end

STATUS_WORDS = {
  'accepted' => '✅ accepts', 'rejected' => '❌ rejects', 'unsupported' => 'not supported', 'missing' => 'not tested',
  'ok' => '✅ clean tokens', 'issues' => '⚠️ tokens with issues', 'error' => '❌ error',
  'loaded' => '✅ loads', 'failed' => '❌ fails'
}.freeze

def reference(definition)
  return '' unless definition && definition['why']

  link = definition['reference'] ? " <a href=\"#{h(definition.dig('reference', 'url'))}\">#{h(definition.dig('reference', 'label'))}</a>" : ''
  "<span class=\"why\"><strong>Why:</strong> #{inline(definition['why'])}#{link}</span>"
end

def why(text, rfc = nil)
  label, url = Interop::Results::RFC[rfc] if rfc
  link = url ? " <a href=\"#{h(url)}\">#{h(label)}</a>" : ''
  "<p class=\"why\"><strong>Why:</strong> #{inline(text)}#{link}</p>"
end

def word(status)
  STATUS_WORDS.fetch(status.to_s, status.to_s)
end

TABS_SCRIPT = File.read(File.join(__dir__, '..', 'web', 'tabs.js'))

def layout(title:, root:, body:, current: nil)
  links = { 'latest' => ['Latest', "#{root}index.html"], 'history' => ['History', "#{root}history.html"] }.map do |key, (label, href)|
    "<a href=\"#{href}\"#{key == current ? ' aria-current="page"' : ''}>#{label}</a>"
  end
  <<~HTML
    <!doctype html>
    <html lang="en">
    <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>#{h(title)}</title>
    <meta name="description" content="How JWT libraries in different languages handle each other's tokens and tokens that bend the RFCs.">
    <script>document.documentElement.classList.add('js')</script>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=Roboto+Mono:wght@400;500&display=swap">
    <link rel="stylesheet" href="#{root}style.css">
    </head>
    <body>
    <header class="site">
    <a class="brand" href="#{root}index.html" aria-label="JWT interop"><span class="part header">jwt</span><span class="dot">.</span><span class="part payload">inter</span><span class="dot">.</span><span class="part signature">op</span></a>
    <nav>#{links.join}<a href="https://github.com/#{REPOSITORY}">Source</a></nav>
    </header>
    <main>
    #{body}
    </main>
    <footer class="site">
    <p>Generated from the <a href="https://github.com/#{REPOSITORY}/actions/workflows/interop.yml">Interop workflow</a>. Every run installs the latest release of each library.</p>
    </footer>
    <script>
    #{TABS_SCRIPT.strip}
    </script>
    </body>
    </html>
  HTML
end

Panel = Struct.new(:id, :tab, :title, :body, :badge, keyword_init: true)

def panel(id, tab, title, body, badge: nil)
  Panel.new(id: id, tab: tab, title: title, body: body, badge: badge)
end

def panel_html(panel, active: false)
  <<~HTML
    <section id="#{panel.id}" class="panel#{active ? ' active' : ''}">
    <h2>#{h(panel.title)}</h2>
    <div class="panel-body">
    #{panel.body}
    </div>
    </section>
  HTML
end

def tabbed(panels)
  links = panels.each_with_index.map do |panel, index|
    badge = panel.badge ? "<span class=\"badge\">#{h(panel.badge)}</span>" : ''
    "<a href=\"##{panel.id}\" id=\"tab-#{panel.id}\"#{index.zero? ? ' class="active"' : ''}>#{h(panel.tab)}#{badge}</a>"
  end
  <<~HTML
    <nav class="tabs" aria-label="Sections"><div class="tabs-track">#{links.join}</div></nav>
    <div class="panels">
    #{panels.each_with_index.map { |panel, index| panel_html(panel, active: index.zero?) }.join}
    </div>
  HTML
end

def table(headers, rows, classes: nil)
  head = headers.map { |header| "<th scope=\"col\">#{header}</th>" }.join
  body = rows.map { |row| "<tr>#{row.join}</tr>" }.join("\n")
  "<div class=\"table\"><table#{classes ? " class=\"#{classes}\"" : ''}><thead><tr>#{head}</tr></thead><tbody>\n#{body}\n</tbody></table></div>"
end

def td(text, css = nil, title: nil, html: false)
  attributes = +''
  attributes << " class=\"#{css}\"" if css
  attributes << " title=\"#{h(title)}\"" if title && !title.empty?
  "<td#{attributes}>#{html ? text : h(text)}</td>"
end

def library_cell(id, library)
  url = Interop::LIBRARY_URLS[id]
  name = url ? "<a href=\"#{h(url)}\">#{h(id)}</a>" : h(id)
  version = [library&.fetch('version', nil), library&.fetch('released', nil)].compact.map { |part| h(part) }.join(' · ')
  "<th scope=\"row\">#{name}<span class=\"version\">#{version}</span></th>"
end

def variant_cell(outcomes, cases, expected)
  relevant = cases.reject { |item| %w[missing unsupported].include?(outcomes.dig(item['id'], 'status') || 'missing') }
  return td('–', 'na', title: 'Not supported') if relevant.empty?

  accepted = relevant.select { |item| outcomes.dig(item['id'], 'status') == 'accepted' }
  rejected = relevant - accepted
  details = []
  details << "Accepted #{accepted.map { |item| item['alg'] }.join(', ')}" unless accepted.empty?
  details += rejected.map { |item| "Rejected #{item['alg']}: #{outcomes.dig(item['id'], 'error')}" }
  text, status = if rejected.empty? then %w[✅ accepted]
                 elsif accepted.empty? then %w[❌ rejected]
                 else ['⚠️', 'mixed']
                 end
  td(text, status == expected ? 'good' : 'warn', title: details.join("\n"))
end

DUPLICATE_CELLS = {
  'rejects' => ['❌ rejects', 'good', 'Rejects tokens that repeat a name'],
  'last' => ['✅ last value', 'good', 'Uses the last value, as the RFC allows'],
  'first' => ['⚠️ first value', 'warn', 'Uses the first value, which the RFC does not allow'],
  'both' => ['⚠️ accepts both', 'warn', 'Accepts the token whichever copy is wrong'],
  'unchecked' => ['– no `exp` check', 'na', 'Accepts the expired token, so it does not check `exp`'],
  'unsupported' => ['–', 'na', 'Not supported']
}.freeze

def duplicate_cell(outcomes, cases_by_variant, variants, part)
  handling = Interop::Results.duplicate_handling(outcomes, cases_by_variant, part)
  text, css, summary = DUPLICATE_CELLS.fetch(handling)
  details = [summary] + Interop::Results::DUPLICATES.fetch(part).values.flat_map do |variant|
    cases_by_variant.fetch(variant, []).map do |item|
      outcome = outcomes[item['id']] || { 'status' => 'missing' }
      "#{variants.dig(variant, 'title').delete('`')}: #{outcome['status']}#{outcome['error'] ? " (#{outcome['error']})" : ''}"
    end
  end
  td(inline(text), css, title: details.join("\n"), html: true)
end

def duplicates_panel(run, variants, cases_by_variant, versions)
  group_variants = variants.select { |_, variant| variant['group'] == 'duplicates' }
  legend = group_variants.map do |key, variant|
    definition = variant['why'] ? variant : variant.merge(Interop::Results.why(key))
    note = definition['why'] == Interop::Results::DUPLICATE_WHY ? '' : " #{reference(definition)}"
    "<dt>#{inline(variant['title'])}</dt><dd>#{inline(variant['description'])}.#{note}</dd>"
  end.join
  rows = run.fetch('verified').map do |id, outcomes|
    [library_cell(id, versions[id]),
     duplicate_cell(outcomes, cases_by_variant, variants, 'header'),
     duplicate_cell(outcomes, cases_by_variant, variants, 'payload')]
  end
  header_label, header_url = Interop::Results::RFC.fetch('header_names')
  claim_label, claim_url = Interop::Results::RFC.fetch('claim_names')
  panel('duplicates', 'Repeated names', 'Repeated names', <<~HTML)
    <p>Each library tried HS256 tokens that repeat a header parameter or a claim. One copy is valid and the other is wrong, so the result shows which copy the library used.</p>
    <p class="why"><strong>Why:</strong> #{inline(Interop::Results::DUPLICATE_WHY)} <a href="#{h(header_url)}">#{h(header_label)}</a>, <a href="#{h(claim_url)}">#{h(claim_label)}</a></p>
    <dl class="variants">#{legend}</dl>
    #{table(['Library', inline('Header: two `alg`'), inline('Payload: two `exp`')], rows)}
  HTML
end

NESTED_CELLS = {
  'verifies' => ['✅ verifies both layers', 'good', 'Unwraps the nested token and verifies the inner token too'],
  'rejects' => ['❌ not supported', 'good', 'Rejects nested tokens in a normal decode call'],
  'skips_signature' => ['⚠️ skips inner signature', 'bad', 'Unwraps the nested token without checking the inner signature'],
  'unsigned_inner' => ['⚠️ unsigned inner token', 'warn', 'Accepts an inner token with `"alg":"none"`'],
  'opaque' => ['⚠️ any payload', 'warn', 'Accepts a payload that is not JSON, so it hands back the inner token as a string'],
  'unsupported' => ['–', 'na', 'Not supported']
}.freeze

def nested_cell(outcomes, cases_by_variant, variants)
  text, css, summary = NESTED_CELLS.fetch(Interop::Results.nested_handling(outcomes, cases_by_variant))
  details = [summary] + %w[nested nested_bad_inner nested_inner_none].flat_map do |variant|
    cases_by_variant.fetch(variant, []).map do |item|
      outcome = outcomes[item['id']] || { 'status' => 'missing' }
      "#{variants.dig(variant, 'title')}: #{outcome['status']}#{outcome['error'] ? " (#{outcome['error']})" : ''}"
    end
  end
  td(inline(text), css, title: details.join("\n"), html: true)
end

def nested_panel(run, variants, cases_by_variant, versions)
  group_variants = variants.select { |_, variant| variant['group'] == 'nested' }
  legend = group_variants.map do |key, variant|
    definition = variant['why'] ? variant : variant.merge(Interop::Results.why(key))
    note = definition['why'] == Interop::Results::NESTED_WHY ? '' : " #{reference(definition)}"
    "<dt>#{inline(variant['title'])}</dt><dd>#{inline(variant['description'])}.#{note}</dd>"
  end.join
  rows = run.fetch('verified').map do |id, outcomes|
    [library_cell(id, versions[id]),
     nested_cell(outcomes, cases_by_variant, variants),
     variant_cell(outcomes, cases_by_variant.fetch('opaque_payload', []), 'rejected')]
  end
  panel('nested', 'Nested tokens', 'Nested tokens', <<~HTML)
    <p>Each library tried, with its normal decode call, HS256 tokens that carry another HS256 token as their payload.</p>
    #{why(Interop::Results::NESTED_WHY, 'nested')}
    <dl class="variants">#{legend}</dl>
    #{table(['Library', 'Nested token', 'Payload not JSON'], rows)}
  HTML
end

def changes_panel(changes, previous, root)
  count = changes ? Interop::Changes.count(changes) : 0
  panel('changes', 'Changes', 'Changes since the last run', changes_body(changes, previous, root), badge: count.positive? ? count : nil)
end

def changes_body(changes, previous, root)
  return '<p>This is the first recorded run.</p>' unless changes

  link = "<a href=\"#{root}runs/#{h(previous['run']['slug'])}.html\">#{h(date(previous))}</a>"
  return "<p>Nothing changed since the run on #{link}.</p>" if Interop::Changes.count(changes).zero?

  parts = ["<p>Compared with the run on #{link}.</p>"]
  unless changes['versions'].empty?
    items = changes['versions'].map do |change|
      if change['from'].nil? then "<li><strong>#{h(change['library'])}</strong> was added at #{h(change['to'])}</li>"
      elsif change['to'].nil? then "<li><strong>#{h(change['library'])}</strong> was removed</li>"
      else "<li><strong>#{h(change['library'])}</strong> #{h(change['from'])} → #{h(change['to'])}</li>"
      end
    end
    parts << "<h3>Library versions</h3><ul>#{items.join}</ul>"
  end
  unless changes['behaviour'].empty?
    rows = changes['behaviour'].map do |change|
      [td(change['library']), td(change['what'], html: false), td(word(change['from'])), td(word(change['to']), 'changed')]
    end
    parts << "<h3>Behaviour</h3>#{table(%w[Library What Before Now], rows)}"
  end
  unless changes['jwks'].empty?
    format = ->(value) { value.is_a?(Hash) ? tally(value) : Array(value).join(', ') }
    rows = changes['jwks'].map do |change|
      [td(change['provider']), td(change['what']), td(format.call(change['from'])), td(format.call(change['to']), 'changed')]
    end
    parts << "<h3>Identity provider keys</h3>#{table(%w[Provider What Before Now], rows)}"
  end
  parts.join("\n")
end

ROLE_NOTES = {
  'encryption' => 'An encryption key, not used for signatures',
  'short' => 'An RSA key shorter than 2048 bits, which RFC 7518 does not allow for signatures'
}.freeze

def keys_panel(run, versions)
  keys = run['keys'] || { 'providers' => {}, 'libraries' => {} }
  github = run['github_token'] || { 'token' => { 'error' => 'Not checked in this run' }, 'libraries' => {} }
  providers = keys['providers']
  ids = (keys['libraries'].keys + github['libraries'].keys).uniq.sort
  rows = ids.map do |id|
    outcome = github['libraries'][id] || { 'status' => 'missing' }
    github_cell = case outcome['status']
                  when 'accepted' then td('✅', 'good')
                  when 'rejected' then td('❌', 'bad', title: outcome['error'])
                  else td('–', 'na')
                  end
    library = keys['libraries'][id]
    unless library && library['status'] == 'supported'
      next [library_cell(id, versions[id]), github_cell, td('–', 'na', title: 'No JWK support'), td('–', 'na'), td('–', 'na')]
    end

    sets = library['sets']
    failed = sets.select { |_, set| set['status'] == 'failed' }
    set_cell = if sets.values.all? { |set| set['status'] == 'unsupported' } then td('–', 'na', title: 'No API for a whole JWK Set')
               elsif failed.empty? then td("✅ #{sets.size} of #{sets.size}", 'good')
               else td("❌ #{sets.size - failed.size} of #{sets.size}", 'bad', title: failed.map { |name, set| "#{name}: #{set['error']}" }.join("\n"))
               end
    signing_failures = sets.sum { |name, set| set['failed'].count { |key| providers.dig(name, key['index'], 'role') == 'signing' } }
    loaded = sets.values.sum { |set| set['loaded'] }
    total = sets.values.sum { |set| set['keys'] }
    [library_cell(id, versions[id]), github_cell, set_cell,
     td("#{signing_failures.zero? ? '✅' : '⚠️'} #{loaded} of #{total}", signing_failures.zero? ? 'good' : 'warn',
        title: "#{signing_failures} signing keys could not be loaded"),
     td(failed.empty? ? '–' : failed.keys.join(', '), failed.empty? ? nil : 'bad')]
  end

  failures = Hash.new { |hash, key| hash[key] = [] }
  keys['libraries'].each do |id, library|
    Array(library['sets']).each { |name, set| set['failed'].each { |key| failures[[name, key['index']]] << [id, key['error']] } }
  end
  detail_rows = failures.sort_by { |(name, index), _| [name.downcase, index] }.map do |(name, index), by|
    key = providers.dig(name, index) || {}
    label = [key['type'], key['alg'], key['use'] && "use #{key['use']}"].compact.join(' · ')
    ["<th scope=\"row\">#{h(name)}</th>", td(key['kid'] ? "<code>#{h(key['kid'].to_s[0, 24])}</code>" : "key #{index + 1}", html: true),
     td(label, %w[encryption short].include?(key['role']) ? 'na' : nil, title: ROLE_NOTES[key['role']]),
     td(by.map(&:first).join(', '), key['role'] == 'signing' ? 'warn' : nil, title: by.map { |library, error| "#{library}: #{error}" }.join("\n"))]
  end
  token = github['token']
  token_text = if token['error'] then "No GitHub token in this run: #{h(token['error'])}."
               else
                 "A GitHub Actions token issued during this run (#{h(token['alg'])}, key <code>#{h(token['kid'].to_s[0, 16])}</code>, valid for #{token['lifetime']} seconds) " \
                   'was verified by each library against the JWKS GitHub publishes, checking the issuer and audience where the library can. ' \
                   'Libraries without JWK support were given the key as a PEM.'
               end
  details = detail_rows.empty? ? '' : "<details><summary>Keys that some libraries could not load (#{detail_rows.size})</summary>#{table(['Provider', 'Key', 'Type', 'Could not load it'], detail_rows)}</details>"
  panel('real-world', 'Real keys', 'Real keys and tokens', <<~HTML)
    <p>#{token_text}</p>
    <p>Each library that reads JWKs also loaded the key sets of all #{providers.size} identity providers, and each key in them on its own. Encryption keys, RSA keys shorter than 2048 bits, and curves a library doesn't support can fail on their own. A whole set should still load.</p>
    #{why('Implementations should ignore keys they do not understand instead of rejecting the whole set. A library that fails on one unusual key cannot verify any token from that provider.', 'jwk_set')}
    #{table(['Library', 'GitHub token', 'Key sets loaded', 'Keys loaded', 'Sets that failed'], rows)}
    #{details}
  HTML
end

def run_page(run, previous, changes, root)
  algorithms = run.fetch('algorithms')
  variants = run.fetch('variants')
  cases_by_variant = run.fetch('cases').group_by { |item| item['variant'] }
  versions = run.fetch('libraries').to_h { |library| [library['id'], library] }
  languages = run.fetch('libraries').map { |library| library['language'] }.uniq
  meta = ["#{run.fetch('libraries').size} libraries in #{languages.size} languages"]
  meta << "<a href=\"#{h(run.dig('run', 'url'))}\">workflow run</a>" if run.dig('run', 'url')
  meta << "<a href=\"https://github.com/#{REPOSITORY}/commit/#{h(run.dig('run', 'commit'))}\">commit #{h(run.dig('run', 'commit').to_s[0, 7])}</a>" if run.dig('run', 'commit')
  meta << "<a href=\"#{root}data/#{h(run['run']['slug'])}.json\">raw data</a>"

  intro = <<~HTML
    <section class="intro">
    <h1>Results from #{h(date(run))}</h1>
    <p class="meta">#{meta.join(' · ')}</p>
    <p>Every library signs tokens with each algorithm it supports, verifies a sample of the tokens from all the others, and tries tokens that are written in other encodings or bend other rules. Every hand-built token carries a valid signature over its parts exactly as written.</p>
    <p class="legend">✅ accepted or worked · ❌ rejected or failed · ⚠️ only for some algorithms · – not supported. The colour says whether that is what the RFCs require: <span class="good">green</span> yes, <span class="warn">amber</span> more lenient or stricter, <span class="bad">red</span> broken. Hover over a cell for details and errors.</p>
    </section>
  HTML
  panels = [changes_panel(changes, previous, root)]

  rows = run.fetch('produced').map do |id, by_algorithm|
    [library_cell(id, versions[id])] + algorithms.map do |alg|
      entry = by_algorithm[alg] || { 'status' => 'unsupported' }
      case entry['status']
      when 'ok' then td('✅', 'good', title: 'base64url without padding, and the header names the algorithm')
      when 'issues' then td("⚠️ #{inline(entry['issues'].join(', '))}", 'warn', html: true)
      when 'error' then td('❌', 'bad', title: entry['error'])
      else td('–', 'na', title: 'Not supported')
      end
    end
  end
  stats = run.fetch('token_stats')
  panels << panel('producing', 'Created tokens', 'Tokens created by each library', <<~HTML)
    <p>Each library signed the same payloads with each algorithm it supports. ✅ means every token was base64url without padding and its header named the algorithm that was asked for. #{stats['with_url_characters']} of #{stats['total']} tokens contain <code>-</code> or <code>_</code>, so a library using the standard alphabet would have shown up.</p>
    #{why('A token that is padded, uses the standard alphabet, or names another algorithm is rejected by libraries that follow the RFC.', 'base64url')}
    #{table(['Library'] + algorithms, rows)}
  HTML

  rows = run.fetch('verified').map do |id, outcomes|
    [library_cell(id, versions[id])] + algorithms.map do |alg|
      outcome = outcomes["case #{alg} canonical"] || { 'status' => 'missing' }
      case outcome['status']
      when 'accepted' then td('✅', 'good')
      when 'rejected' then td('❌', 'bad', title: outcome['error'])
      else td('–', 'na', title: 'Not supported')
      end
    end
  end
  panels << panel('algorithms', 'Normal tokens', 'Verifying a normal token', <<~HTML)
    <p>Each library tried to verify a correctly written token for each algorithm.</p>
    #{why('Every library has to accept a token written the way the RFC says. ML-DSA comes from RFC 9964, and `Ed25519` from RFC 9864.', 'compact')}
    #{table(['Library'] + algorithms, rows)}
  HTML

  [
    ['encoding', 'encodings', 'Encodings', 'Tokens with other encodings', 'Each library tried to verify an HS256, RS256 and ES256 token written in another encoding.'],
    ['edge', 'edge-cases', 'Edge cases', 'Other edge cases', 'Each library tried to verify tokens that bend other rules.']
  ].each do |group, anchor, tab, title, description|
    group_variants = variants.select { |_, variant| variant['group'] == group }
    legend = group_variants.map do |key, variant|
      definition = variant['why'] ? variant : variant.merge(Interop::Results.why(key))
      "<dt>#{inline(variant['title'])}</dt><dd>#{inline(variant['description'])}. #{reference(definition)}</dd>"
    end.join
    rows = run.fetch('verified').map do |id, outcomes|
      [library_cell(id, versions[id])] + group_variants.map do |variant, definition|
        variant_cell(outcomes, cases_by_variant.fetch(variant, []), definition['expected'])
      end
    end
    headers = ['Library'] + group_variants.map { |_, variant| inline(variant['title']) }
    panels << panel(anchor, tab, title, "<p>#{h(description)}</p>\n<dl class=\"variants\">#{legend}</dl>\n#{table(headers, rows)}")
  end

  panels << duplicates_panel(run, variants, cases_by_variant, versions) if variants.any? { |_, variant| variant['group'] == 'duplicates' }
  panels << nested_panel(run, variants, cases_by_variant, versions) if variants.any? { |_, variant| variant['group'] == 'nested' }

  rows = run.fetch('cross').map do |id, summary|
    failed_for = summary['failures'].map { |failure| "#{failure['producer']} #{failure['alg']}" }.uniq
    errors = summary['failures'].map { |failure| "#{failure['producer']} #{failure['alg']}: #{failure['error']}" }.join("\n")
    [library_cell(id, versions[id]),
     td("#{failed_for.empty? ? '✅' : '⚠️'} #{summary['verified']} of #{summary['total']}", failed_for.empty? ? 'good' : 'warn'),
     td(failed_for.empty? ? '–' : failed_for.join(', '), title: errors)]
  end
  panels << panel('cross', 'Other libraries', 'Tokens from other libraries', <<~HTML)
    <p>Each library tried to verify a sample of the tokens created by all the other libraries, for the algorithms it supports.</p>
    #{why('A token from one library has to verify in another. This is what breaks when a library writes or reads tokens differently.')}
    #{table(['Library', 'Verified', 'Failed for'], rows)}
  HTML

  panels << keys_panel(run, versions) if run['keys'] || run['github_token']

  jwks = run.fetch('jwks')
  unless jwks.empty?
    rows = jwks.map do |provider|
      if provider['error']
        next ["<th scope=\"row\">#{h(provider['provider'])}</th>", td('–', 'na'), td('–', 'na'), td('–', 'na'), td('–', 'na'),
              td('–', 'na'), td('–', 'na'), td('unreachable', 'bad', title: provider['error'])]
      end
      types = provider['types'].map do |type, count|
        label = count > 1 ? "#{type} ×#{count}" : type
        (bits = type[/\ARSA (\d+)\z/, 1]) && bits.to_i < 2048 ? "<span class=\"warn\">#{h(label)}</span>" : h(label)
      end.join(', ')
      certificates = provider['certificates'].map { |member, count| "<code>#{h(member)}</code> ×#{count}" }.join(', ')
      extra = provider['extra_members'].map { |member| "<code>#{h(member)}</code>" }.join(', ')
      findings = provider['findings']
      ["<th scope=\"row\"><a href=\"#{h(provider['jwks_uri'])}\">#{h(provider['provider'])}</a></th>",
       td(provider['keys']), td(types, html: true), td(tally(provider['alg']), provider['alg'].key?('not set') ? 'warn' : nil),
       td(tally(provider['use'])), td(certificates.empty? ? '–' : certificates, html: true),
       td(extra.empty? ? '–' : extra, html: true),
       findings.empty? ? td('✅', 'good') : td("⚠️ #{findings.first(3).join('; ')}", 'warn', title: findings.join("\n"))]
    end
    panels << panel('jwks', 'Provider keys', 'Keys published by identity providers', <<~HTML)
      <p>The JWKS each provider publishes, found through its OpenID Connect discovery document. Amber marks RSA keys shorter than 2048 bits and keys without <code>alg</code>, which leave the algorithm to the token or the library. <code>x5c</code> holds a certificate chain, and <code>x5t</code> and <code>x5t#S256</code> are certificate thumbprints. Other members are not defined in RFC 7517 or RFC 7518. Encoding checks that base64url values have no padding and use the URL-safe alphabet.</p>
      #{why('RSA keys for RS256 and PS256 must be at least 2048 bits. A key without `alg` lets the token pick the algorithm, which is how algorithm confusion attacks start.', 'rsa_size')}
      #{table(['Provider', 'Keys', 'Key types', '<code>alg</code>', '<code>use</code>', 'Certificates', 'Other members', 'Encoding'], rows)}
    HTML
  end

  intro + tabbed(panels)
end

FileUtils.rm_rf(output)
FileUtils.mkdir_p(File.join(output, 'runs'))
FileUtils.mkdir_p(File.join(output, 'data'))
FileUtils.cp(File.join(__dir__, '..', 'web', 'style.css'), File.join(output, 'style.css'))
File.write(File.join(output, '.nojekyll'), '')
File.write(File.join(output, 'CNAME'), "#{DOMAIN}\n") if DOMAIN

entries = runs.each_with_index.map do |run, index|
  previous = index.positive? ? runs[index - 1] : nil
  changes = Interop::Changes.between(previous, run)
  slug = run['run']['slug']
  File.write(File.join(output, 'runs', "#{slug}.html"), layout(title: "JWT interop, #{date(run)}", root: '../', current: 'history', body: run_page(run, previous, changes, '../')))
  File.write(File.join(output, 'data', "#{slug}.json"), JSON.generate(run))
  { 'run' => run, 'changes' => changes }
end

latest = entries.last
File.write(File.join(output, 'index.html'), layout(title: 'JWT interop', root: '', current: 'latest', body: run_page(latest['run'], entries[-2]&.dig('run'), latest['changes'], '')))
File.write(File.join(output, 'data', 'latest.json'), JSON.generate(latest['run']))
File.write(File.join(output, 'data', 'index.json'), JSON.pretty_generate(entries.map { |entry| entry['run'].slice('generated_at', 'run') }))

rows = entries.reverse.map do |entry|
  run = entry['run']
  changes = entry['changes']
  updated = changes ? changes['versions'].map { |change| "#{change['library']} #{change['to'] || 'removed'}" } : []
  [
    "<th scope=\"row\"><a href=\"runs/#{h(run['run']['slug'])}.html\">#{h(date(run))}</a></th>",
    td(run.dig('run', 'event') || '–'),
    td(run.fetch('libraries').size),
    td(changes ? (updated.empty? ? '–' : updated.join(', ')) : 'first run'),
    td(changes ? changes['behaviour'].size : '–', changes && changes['behaviour'].any? ? 'changed' : nil),
    td(changes ? changes['jwks'].size : '–')
  ]
end
history_body = <<~HTML
  <section class="intro">
  <h1>History</h1>
  <p>Every run of the workflow on <code>main</code> is kept. Each run lists what changed since the one before: library versions, how libraries behave, and the keys identity providers publish. The raw results are in <a href="data/index.json">data/index.json</a>.</p>
  </section>
  #{panel_html(panel('runs', 'Runs', "#{entries.size} recorded #{entries.size == 1 ? 'run' : 'runs'}", table(['Run', 'Trigger', 'Libraries', 'Library updates', 'Behaviour changes', 'Key changes'], rows)), active: true)}
HTML
File.write(File.join(output, 'history.html'), layout(title: 'JWT interop history', root: '', current: 'history', body: history_body))

puts "Built #{entries.size} runs into #{output}"
