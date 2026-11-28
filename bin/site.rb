# frozen_string_literal: true

require 'cgi'
require 'json'
require 'fileutils'
require 'time'
require_relative '../lib/interop/changes'
require_relative '../lib/interop/libraries'

history = ARGV.fetch(0, 'history')
output = ARGV.fetch(1, '_site')
REPOSITORY = ENV.fetch('GITHUB_REPOSITORY', 'anakinj/jwt-interop')
DOMAIN = ENV.fetch('SITE_DOMAIN', nil)

runs = Dir[File.join(history, 'runs', '*.json')].map { |path| JSON.parse(File.read(path)) }
                                                .select { |run| run['schema'] == 1 }
                                                .sort_by { |run| run['generated_at'] }
abort "No runs found in #{history}/runs" if runs.empty?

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
  'accepted' => 'accepts', 'rejected' => 'rejects', 'unsupported' => 'not supported', 'missing' => 'not tested',
  'ok' => 'clean tokens', 'issues' => 'tokens with issues', 'error' => 'error'
}.freeze

def word(status)
  STATUS_WORDS.fetch(status.to_s, status.to_s)
end

def layout(title:, root:, body:)
  <<~HTML
    <!doctype html>
    <html lang="en">
    <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>#{h(title)}</title>
    <meta name="description" content="How JWT libraries in different languages handle each other's tokens and tokens that bend the RFCs.">
    <link rel="stylesheet" href="#{root}style.css">
    </head>
    <body>
    <header class="site">
    <a class="brand" href="#{root}index.html">JWT interop</a>
    <nav><a href="#{root}index.html">Latest</a><a href="#{root}history.html">History</a><a href="https://github.com/#{REPOSITORY}">Source</a></nav>
    </header>
    <main>
    #{body}
    </main>
    <footer class="site">
    <p>Generated from the <a href="https://github.com/#{REPOSITORY}/actions/workflows/interop.yml">Interop workflow</a>. Every run installs the latest release of each library.</p>
    </footer>
    </body>
    </html>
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

def library_cell(id, version)
  url = Interop::LIBRARY_URLS[id]
  name = url ? "<a href=\"#{h(url)}\">#{h(id)}</a>" : h(id)
  "<th scope=\"row\">#{name}<span class=\"version\">#{h(version)}</span></th>"
end

def variant_cell(outcomes, cases, expected)
  relevant = cases.reject { |item| %w[missing unsupported].include?(outcomes.dig(item['id'], 'status') || 'missing') }
  return td('–', 'na', title: 'Not supported') if relevant.empty?

  accepted = relevant.select { |item| outcomes.dig(item['id'], 'status') == 'accepted' }
  errors = relevant.filter_map do |item|
    error = outcomes.dig(item['id'], 'error')
    "#{item['alg']}: #{error}" if error
  end.join("\n")
  text, status = if accepted.size == relevant.size then %w[accepts accepted]
                 elsif accepted.empty? then %w[rejects rejected]
                 else ["accepts #{accepted.map { |item| item['alg'] }.join(', ')}", 'mixed']
                 end
  td(text, status == expected ? 'good' : 'warn', title: errors)
end

def changes_section(changes, previous, root)
  return '<section id="changes"><h2>Changes</h2><p>This is the first recorded run.</p></section>' unless changes

  link = "<a href=\"#{root}runs/#{h(previous['run']['slug'])}.html\">#{h(date(previous))}</a>"
  return "<section id=\"changes\"><h2>Changes</h2><p>Nothing changed since the run on #{link}.</p></section>" if Interop::Changes.count(changes).zero?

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
  "<section id=\"changes\"><h2>Changes</h2>#{parts.join("\n")}</section>"
end

def run_page(run, previous, changes, root)
  algorithms = run.fetch('algorithms')
  variants = run.fetch('variants')
  cases_by_variant = run.fetch('cases').group_by { |item| item['variant'] }
  versions = run.fetch('libraries').to_h { |library| [library['id'], library['version']] }
  languages = run.fetch('libraries').map { |library| library['language'] }.uniq
  meta = ["#{run.fetch('libraries').size} libraries in #{languages.size} languages"]
  meta << "<a href=\"#{h(run.dig('run', 'url'))}\">workflow run</a>" if run.dig('run', 'url')
  meta << "<a href=\"https://github.com/#{REPOSITORY}/commit/#{h(run.dig('run', 'commit'))}\">commit #{h(run.dig('run', 'commit').to_s[0, 7])}</a>" if run.dig('run', 'commit')
  meta << "<a href=\"#{root}data/#{h(run['run']['slug'])}.json\">raw data</a>"

  sections = []
  sections << <<~HTML
    <section class="intro">
    <h1>Results from #{h(date(run))}</h1>
    <p class="meta">#{meta.join(' · ')}</p>
    <p>Every library signs tokens with each algorithm it supports, verifies a sample of the tokens from all the others, and tries tokens that are written in other encodings or bend other rules. Every hand-built token carries a valid signature over its parts exactly as written.</p>
    <p class="legend"><span class="good">Green</span> behaves as the RFCs require. <span class="warn">Amber</span> is more lenient or stricter than the RFCs. <span class="bad">Red</span> is an error. <span class="na">Grey</span> is not supported. Hover over a cell to see the error a library gave.</p>
    </section>
  HTML
  sections << changes_section(changes, previous, root)

  rows = run.fetch('produced').map do |id, by_algorithm|
    [library_cell(id, versions[id])] + algorithms.map do |alg|
      entry = by_algorithm[alg] || { 'status' => 'unsupported' }
      case entry['status']
      when 'ok' then td('✓', 'good', title: 'base64url without padding, and the header names the algorithm')
      when 'issues' then td(inline(entry['issues'].join(', ')), 'warn', html: true)
      when 'error' then td('error', 'bad', title: entry['error'])
      else td('–', 'na', title: 'Not supported')
      end
    end
  end
  stats = run.fetch('token_stats')
  sections << <<~HTML
    <section id="producing">
    <h2>Tokens created by each library</h2>
    <p>Each library signed the same payloads with each algorithm it supports. A tick means every token was base64url without padding and its header named the algorithm that was asked for. #{stats['with_url_characters']} of #{stats['total']} tokens contain <code>-</code> or <code>_</code>, so a library using the standard alphabet would have shown up.</p>
    #{table(['Library'] + algorithms, rows)}
    </section>
  HTML

  rows = run.fetch('verified').map do |id, outcomes|
    [library_cell(id, versions[id])] + algorithms.map do |alg|
      outcome = outcomes["case #{alg} canonical"] || { 'status' => 'missing' }
      case outcome['status']
      when 'accepted' then td('✓', 'good')
      when 'rejected' then td('✗', 'bad', title: outcome['error'])
      else td('–', 'na', title: 'Not supported')
      end
    end
  end
  sections << <<~HTML
    <section id="algorithms">
    <h2>Verifying a normal token</h2>
    <p>Each library tried to verify a correctly written token for each algorithm.</p>
    #{table(['Library'] + algorithms, rows)}
    </section>
  HTML

  [
    ['encoding', 'encodings', 'Tokens with other encodings', 'Each library tried to verify an HS256, RS256 and ES256 token written in another encoding.'],
    ['edge', 'edge-cases', 'Other edge cases', 'Each library tried to verify tokens that bend other rules.']
  ].each do |group, anchor, title, intro|
    group_variants = variants.select { |_, variant| variant['group'] == group }
    legend = group_variants.map { |_, variant| "<dt>#{inline(variant['title'])}</dt><dd>#{inline(variant['description'])}.</dd>" }.join
    rows = run.fetch('verified').map do |id, outcomes|
      [library_cell(id, versions[id])] + group_variants.map do |variant, definition|
        variant_cell(outcomes, cases_by_variant.fetch(variant, []), definition['expected'])
      end
    end
    headers = ['Library'] + group_variants.map { |_, variant| inline(variant['title']) }
    sections << "<section id=\"#{anchor}\"><h2>#{h(title)}</h2><p>#{h(intro)}</p><dl class=\"variants\">#{legend}</dl>#{table(headers, rows)}</section>"
  end

  rows = run.fetch('cross').map do |id, summary|
    failed_for = summary['failures'].map { |failure| "#{failure['producer']} #{failure['alg']}" }.uniq
    errors = summary['failures'].map { |failure| "#{failure['producer']} #{failure['alg']}: #{failure['error']}" }.join("\n")
    [library_cell(id, versions[id]),
     td("#{summary['verified']} of #{summary['total']}", failed_for.empty? ? 'good' : 'warn'),
     td(failed_for.empty? ? '–' : failed_for.join(', '), title: errors)]
  end
  sections << <<~HTML
    <section id="cross">
    <h2>Tokens from other libraries</h2>
    <p>Each library tried to verify a sample of the tokens created by all the libraries above, for the algorithms it supports.</p>
    #{table(['Library', 'Verified', 'Failed for'], rows)}
    </section>
  HTML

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
       findings.empty? ? td('✓', 'good') : td(findings.first(3).join('; '), 'warn', title: findings.join("\n"))]
    end
    sections << <<~HTML
      <section id="jwks">
      <h2>Keys published by identity providers</h2>
      <p>The JWKS each provider publishes, found through its OpenID Connect discovery document. Amber marks RSA keys shorter than 2048 bits and keys without <code>alg</code>, which leave the algorithm to the token or the library. <code>x5c</code> holds a certificate chain, and <code>x5t</code> and <code>x5t#S256</code> are certificate thumbprints. Other members are not defined in RFC 7517 or RFC 7518. Encoding checks that base64url values have no padding and use the URL-safe alphabet.</p>
      #{table(['Provider', 'Keys', 'Key types', '<code>alg</code>', '<code>use</code>', 'Certificates', 'Other members', 'Encoding'], rows)}
      </section>
    HTML
  end

  sections.join("\n")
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
  File.write(File.join(output, 'runs', "#{slug}.html"), layout(title: "JWT interop, #{date(run)}", root: '../', body: run_page(run, previous, changes, '../')))
  File.write(File.join(output, 'data', "#{slug}.json"), JSON.generate(run))
  { 'run' => run, 'changes' => changes }
end

latest = entries.last
File.write(File.join(output, 'index.html'), layout(title: 'JWT interop', root: '', body: run_page(latest['run'], entries[-2]&.dig('run'), latest['changes'], '')))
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
  <section>
  #{table(['Run', 'Trigger', 'Libraries', 'Library updates', 'Behaviour changes', 'Key changes'], rows)}
  </section>
HTML
File.write(File.join(output, 'history.html'), layout(title: 'JWT interop history', root: '', body: history_body))

puts "Built #{entries.size} runs into #{output}"
