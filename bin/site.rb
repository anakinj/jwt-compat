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

# Plain words for what a library did, used in the list of changes between runs.
STATUS_WORDS = {
  'accepted' => 'accepts', 'rejected' => 'rejects', 'unsupported' => 'not supported', 'missing' => 'not tested',
  'ok' => 'signs cleanly', 'issues' => 'signs with issues', 'error' => 'fails to sign',
  'loaded' => 'loads', 'failed' => 'fails'
}.freeze

LANGUAGES = {
  'c' => 'C', 'cpp' => 'C++', 'dotnet' => '.NET', 'elixir' => 'Elixir', 'go' => 'Go', 'java' => 'Java', 'lua' => 'Lua',
  'node' => 'Node.js', 'php' => 'PHP', 'python' => 'Python', 'ruby' => 'Ruby', 'rust' => 'Rust', 'swift' => 'Swift'
}.freeze

# Language logos from Devicon (MIT licence), pinned to one release.
DEVICON = 'https://cdn.jsdelivr.net/npm/devicon@2.18.0/icons'
LOGOS = {
  'c' => 'c/c-original', 'cpp' => 'cplusplus/cplusplus-original', 'dotnet' => 'dotnetcore/dotnetcore-original',
  'elixir' => 'elixir/elixir-original', 'go' => 'go/go-original', 'java' => 'java/java-original', 'lua' => 'lua/lua-original',
  'node' => 'nodejs/nodejs-original', 'php' => 'php/php-original', 'python' => 'python/python-original',
  'ruby' => 'ruby/ruby-original', 'rust' => 'rust/rust-original', 'swift' => 'swift/swift-original'
}.freeze

REGISTRIES = {
  'npm' => ['npm', 'https://www.npmjs.com/package/%s'],
  'pypi' => ['PyPI', 'https://pypi.org/project/%s/'],
  'go' => ['Go', 'https://pkg.go.dev/%s'],
  'maven' => ['Maven Central', 'https://central.sonatype.com/artifact/%s'],
  'nuget' => ['NuGet', 'https://www.nuget.org/packages/%s'],
  'packagist' => ['Packagist', 'https://packagist.org/packages/%s'],
  'rubygems' => ['RubyGems', 'https://rubygems.org/gems/%s'],
  'crates' => ['crates.io', 'https://crates.io/crates/%s'],
  'hex' => ['Hex', 'https://hex.pm/packages/%s'],
  'github' => ['GitHub releases', 'https://github.com/%s/releases']
}.freeze

# The checks, one tab each, in the order the tabs show them, with the question each one answers.
CHECKS = {
  'algorithms' => ['Algorithms', 'Does each library sign and verify every algorithm it supports, and accept what the other libraries sign?'],
  'attacks' => ['Attacks', 'Does each library stop the known ways of forging a JWT?'],
  'encodings' => ['Encodings', 'What does each library do with padding, standard Base64, unused bits and line breaks?'],
  'edge-cases' => ['Edge cases', 'How does each library handle odd headers and claims, repeated names, and a JWT inside a JWT?'],
  'signatures' => ['Signatures', 'Which unusual forms of ECDSA, RSA and PSS signatures does each library accept?'],
  'real-world' => ['Real-world keys', 'Can each library verify a JWT from GitHub Actions and load the keys identity providers publish?']
}.to_h { |id, (tab, question)| [id, { tab: tab, question: question }] }.freeze

# The verdict on a cell or a check. The symbol and the words mean the same everywhere on the site.
OUTCOMES = { 'good' => 'as the RFCs require', 'warn' => 'more lenient or stricter', 'bad' => 'broken', 'na' => 'not supported' }.freeze
SYMBOLS = { 'good' => '✅', 'warn' => '⚠️', 'bad' => '❌', 'na' => '–' }.freeze
WORST_FIRST = %w[bad warn good na].freeze

LEGEND = "<p class=\"legend\">#{OUTCOMES.map { |status, words| "<span class=\"#{status}\">#{SYMBOLS[status]} #{words}</span>" }.join}" \
         '<span class="hint">Hover over or tap a cell for details.</span></p>'

def reference(definition)
  return '' unless definition && definition['why']

  link = definition['reference'] ? " <a href=\"#{h(definition.dig('reference', 'url'))}\">#{h(definition.dig('reference', 'label'))}</a>" : ''
  "#{inline(definition['why'])}#{link}"
end

def why(text, *rfcs)
  links = rfcs.filter_map do |rfc|
    label, url = Interop::Results::RFC[rfc]
    url && "<a href=\"#{h(url)}\">#{h(label)}</a>"
  end
  "<p class=\"why\"><strong>Why it matters:</strong> #{inline(text)}#{links.empty? ? '' : " #{links.join(', ')}"}</p>"
end

def word(status)
  STATUS_WORDS.fetch(status.to_s, status.to_s)
end

SCRIPT = File.read(File.join(__dir__, '..', 'web', 'site.js'))

def layout(title:, root:, body:, current: nil, head: '')
  links = {
    'latest' => ['Results', "#{root}index.html"],
    'libraries' => ['Libraries', "#{root}libraries.html"],
    'history' => ['History', "#{root}index.html#history"]
  }.map do |key, (label, href)|
    "<a href=\"#{href}\"#{key == current ? ' aria-current="page"' : ''}>#{label}</a>"
  end
  <<~HTML
    <!doctype html>
    <html lang="en">
    <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>#{h(title)}</title>
    <meta name="description" content="Whether JWT libraries in different languages verify each other's JWTs, and how they handle forgeries and input that bends the RFCs.">
    #{head}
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
    <p>Generated from the <a href="https://github.com/#{REPOSITORY}/actions/workflows/interop.yml">Interop workflow</a>. Every run installs the latest release of each library. Language logos from <a href="https://devicon.dev">Devicon</a>.</p>
    </footer>
    <script>
    #{SCRIPT.strip}
    </script>
    </body>
    </html>
  HTML
end

# A tab's content. `statuses` holds how each library did in it, for the overview and the libraries page.
Panel = Struct.new(:id, :tab, :body, :badge, :statuses, keyword_init: true)

def panel(id, body, tab: CHECKS.dig(id, :tab), badge: nil, statuses: nil)
  Panel.new(id: id, tab: tab, body: body, badge: badge, statuses: statuses)
end

def row_status(row)
  classes = row.filter_map { |cell| cell[/\A<td class="(good|warn|bad|na)"/, 1] }
  WORST_FIRST.find { |status| classes.include?(status) } || 'na'
end

def statuses(ids, rows)
  ids.zip(rows).to_h { |id, row| [id, row_status(row)] }
end

def panel_html(panel, active: false)
  question = CHECKS.dig(panel.id, :question)
  <<~HTML
    <section id="#{panel.id}" class="panel#{active ? ' active' : ''}">
    <h2>#{h(panel.tab)}</h2>
    <div class="panel-body">
    #{question ? "<p class=\"ask\">#{inline(question)}</p>" : ''}
    #{panel.body}
    </div>
    </section>
  HTML
end

def filter_box(placeholder)
  <<~HTML
    <div class="filter" hidden>
    <input type="search" placeholder="#{h(placeholder)}" aria-label="Filter libraries" autocomplete="off" spellcheck="false">
    <span class="filter-count" aria-live="polite"></span>
    </div>
  HTML
end

def tabbed(panels)
  links = panels.chunk_while { |a, b| CHECKS.key?(a.id) == CHECKS.key?(b.id) }.map do |group|
    group.map do |panel|
      badge = panel.badge ? "<span class=\"badge\">#{h(panel.badge)}</span>" : ''
      "<a href=\"##{panel.id}\" id=\"tab-#{panel.id}\"#{panel == panels.first ? ' class="active"' : ''}>#{h(panel.tab)}#{badge}</a>"
    end.join
  end
  <<~HTML
    <div class="results">
    <nav class="tabs" aria-label="Sections of the results"><div class="tabs-track">#{links.join('<span class="sep" aria-hidden="true"></span>')}</div></nav>
    #{filter_box('Filter libraries, e.g. python or jose')}
    <div class="panels">
    #{panels.map { |panel| panel_html(panel, active: panel == panels.first) }.join}
    </div>
    </div>
  HTML
end

# A closed section with the explanation of a check, so the table comes first.
def explained(summary, content)
  "<details class=\"explain\"><summary>#{summary}</summary>\n<div class=\"explain-body\">\n#{content}\n</div>\n</details>"
end

def table(headers, rows, classes: nil)
  head = headers.map { |header| "<th scope=\"col\">#{header}</th>" }.join
  body = rows.map { |row| "<tr>#{row.join}</tr>" }.join("\n")
  "<div class=\"table#{classes ? " #{classes}" : ''}\"><table><thead><tr>#{head}</tr></thead><tbody>\n#{body}\n</tbody></table></div>"
end

def td(text, css = nil, title: nil, html: false)
  attributes = +''
  attributes << " class=\"#{css}\"" if css
  attributes << " title=\"#{h(title)}\"" if title && !title.empty?
  "<td#{attributes}>#{html ? text : h(text)}</td>"
end

# A result cell: the symbol gives the verdict, and the words say what the library did.
def mark(status, words = nil, title: nil)
  td([SYMBOLS.fetch(status), words && inline(words)].compact.join(' '), status, title: title, html: true)
end

def language(id, library = nil)
  key = language_key(id, library)
  LANGUAGES.fetch(key, key)
end

def language_key(id, library = nil)
  library&.fetch('language', nil) || id.split('/', 2).first
end

# The logo of a library's language. `alt` is empty where the language is already written next to it.
def logo(key, size, alt: LANGUAGES.fetch(key, key))
  return '' unless LOGOS.key?(key)

  "<img class=\"logo\" src=\"#{DEVICON}/#{LOGOS[key]}.svg\" alt=\"#{h(alt)}\" width=\"#{size}\" height=\"#{size}\" loading=\"lazy\" decoding=\"async\">"
end

def library_name(id, library = nil)
  library&.fetch('name', nil) || id.split('/', 2).last
end

def search_text(id, library = nil)
  "#{id} #{language(id, library)}".downcase
end

def library_cell(id, library)
  url = Interop::LIBRARY_URLS[id]
  # Long names like System.IdentityModel.Tokens.Jwt may wrap after a dot or a slash on a phone.
  name = h(library_name(id, library)).gsub(%r{([./])}, '\1<wbr>')
  name = url ? "<a class=\"name\" href=\"#{h(url)}\">#{name}</a>" : "<span class=\"name\">#{name}</span>"
  details = [language(id, library), library&.fetch('version', nil), library&.fetch('released', nil)].compact.map { |part| h(part) }.join(' · ')
  "<th scope=\"row\" data-library=\"#{h(id)}\" data-search=\"#{h(search_text(id, library))}\">" \
    "<span class=\"library-name\">#{logo(language_key(id, library), 16)}#{name}</span><span class=\"version\">#{details}</span></th>"
end

def expectation(variant)
  case variant['expected']
  when 'accepted' then 'Should accept.'
  when 'either' then 'Either is fine.'
  else variant['group'] == 'attack' ? 'Must reject.' : 'Should reject.'
  end
end

def variant_legend(variants, keys, shared_why = nil)
  items = keys.filter_map do |key|
    next unless (variant = variants[key])

    definition = variant['why'] ? variant : variant.merge(Interop::Results.why(key))
    # A reason shared by the whole group is shown once above it. Runs recorded earlier
    # carry older wording, so this goes by the current definitions.
    note = shared_why && Interop::Results::WHY.dig(key, 1) == shared_why ? '' : " #{reference(definition)}"
    "<div><dt>#{inline(variant['title'])}</dt><dd>#{inline(variant['description'])}. <strong>#{expectation(variant)}</strong>#{note}</dd></div>"
  end
  "<dl class=\"variants\">#{items.join}</dl>"
end

# One variant for one library. Doing something other than the expected answer is amber,
# except for an attack, where accepting the forgery is red.
def variant_cell(outcomes, cases, definition)
  relevant = cases.reject { |item| %w[missing unsupported].include?(outcomes.dig(item['id'], 'status') || 'missing') }
  return mark('na', title: 'Not supported') if relevant.empty?

  accepted, rejected = relevant.partition { |item| outcomes.dig(item['id'], 'status') == 'accepted' }
  details = []
  details << "Accepted #{accepted.map { |item| item['alg'] }.join(', ')}" unless accepted.empty?
  details += rejected.map { |item| "Rejected #{item['alg']}: #{outcomes.dig(item['id'], 'error')}" }
  result, words = if rejected.empty? then %w[accepted accepts]
                  elsif accepted.empty? then %w[rejected rejects]
                  else ['mixed', 'accepts some']
                  end
  expected = definition['expected']
  good = result == expected || (expected == 'either' && result != 'mixed')
  miss = definition['group'] == 'attack' ? 'bad' : 'warn'
  mark(good ? 'good' : miss, words, title: details.join("\n"))
end

def algorithm_cell(run, id, alg)
  signed = run.dig('produced', id, alg) || { 'status' => 'unsupported' }
  verified = run.dig('verified', id, "case #{alg} canonical") || { 'status' => 'missing' }
  signs = %w[ok issues error].include?(signed['status'])
  verifies = %w[accepted rejected].include?(verified['status'])
  return mark('na', title: 'Not supported') unless signs || verifies

  notes = []
  if signs
    notes << { 'ok' => 'Signs: base64url without padding, and the header names the algorithm',
               'issues' => "Signs with #{Array(signed['issues']).join(', ').delete('`')}",
               'error' => "Fails to sign: #{signed['error']}" }.fetch(signed['status'])
  else
    notes << 'Does not sign with this algorithm'
  end
  if verifies
    notes << (verified['status'] == 'accepted' ? 'Verifies a correct JWT' : "Fails to verify a correct JWT: #{verified['error']}")
  else
    notes << 'Does not verify with this algorithm'
  end
  failed = [('sign' if signed['status'] == 'error'), ('verify' if verified['status'] == 'rejected')].compact
  return mark('bad', "fails to #{failed.join(' and ')}", title: notes.join("\n")) unless failed.empty?
  return mark('warn', Array(signed['issues']).join(', '), title: notes.join("\n")) if signed['status'] == 'issues'

  mark('good', title: notes.join("\n"))
end

def cross_cell(summary)
  return mark('na', title: 'Not tested') unless summary && summary['total'].to_i.positive?

  title = "Verified #{summary['verified']} of #{summary['total']} JWTs that the other libraries signed"
  return mark('good', title: title) if summary['failures'].empty?

  errors = summary['failures'].map { |failure| "#{failure['producer']} #{failure['alg']}: #{failure['error']}" }
  mark('warn', "#{summary['total'] - summary['verified']} failed", title: ([title] + errors).join("\n"))
end

def algorithms_panel(run, ids, versions)
  algorithms = run.fetch('algorithms')
  rows = ids.map { |id| [library_cell(id, versions[id])] + algorithms.map { |alg| algorithm_cell(run, id, alg) } + [cross_cell(run.dig('cross', id))] }
  stats = run.fetch('token_stats')
  explanation = <<~HTML
    <p>Each library signed the same payloads with every algorithm it supports, and verified a correct JWT for each one. ✅ means that what it signs is base64url without padding and names the algorithm that was asked for, and that it verifies a correct JWT. #{stats['with_url_characters']} of the #{stats['total']} JWTs signed contain <code>-</code> or <code>_</code>, so a library that used the standard Base64 alphabet would show up.</p>
    <p>The last column is a sample of what all the other libraries signed, for the algorithms this one supports. ML-DSA comes from RFC 9964, and <code>Ed25519</code> from RFC 9864.</p>
    #{why('A JWT signed by one library has to verify in every other. Padding, the standard alphabet, or a header that names another algorithm makes libraries that follow the RFC reject it.', 'base64url', 'compact')}
  HTML
  panel('algorithms', <<~HTML, statuses: statuses(ids, rows))
    #{explained('How this is tested', explanation)}
    #{table(['Library'] + algorithms + ['From others'], rows)}
  HTML
end

# The checks whose columns are each one hand-built JWT, with the group of variants they show.
VARIANT_TABS = {
  'attacks' => ['attack', 'Each library was given JWTs forged in ways that have broken JWT libraries before. None may be accepted, so ❌ marks a library that accepted one.'],
  'encodings' => ['encoding', 'Each library was given an HS256, RS256 and ES256 JWT written in another way. Each one carries a valid signature over its parts exactly as written.'],
  'signatures' => ['signature', 'Each library was given ECDSA, RSA and PSS signatures written in unusual ways.']
}.freeze

def variant_panel(id, run, ids, variants, cases_by_variant, versions)
  group, intro = VARIANT_TABS.fetch(id)
  keys = variants.select { |_, variant| variant['group'] == group }.keys
  return nil if keys.empty?

  rows = ids.map do |library|
    outcomes = run.dig('verified', library)
    [library_cell(library, versions[library])] + keys.map { |key| variant_cell(outcomes, cases_by_variant.fetch(key, []), variants[key]) }
  end
  panel(id, <<~HTML, statuses: statuses(ids, rows))
    #{explained('What each column tests', "<p>#{inline(intro)}</p>\n#{variant_legend(variants, keys)}")}
    #{table(['Library'] + keys.map { |key| inline(variants.dig(key, 'title')) }, rows)}
  HTML
end

DUPLICATE_CELLS = {
  'rejects' => ['good', 'rejects', 'Rejects JWTs that repeat a name'],
  'last' => ['good', 'last value', 'Uses the last value, as the RFC allows'],
  'first' => ['warn', 'first value', 'Uses the first value, which the RFC does not allow'],
  'both' => ['warn', 'accepts both', 'Accepts the JWT whichever copy is wrong'],
  'unchecked' => ['na', 'no `exp` check', 'Accepts the expired JWT, so it does not check `exp`'],
  'unsupported' => ['na', nil, 'Not supported']
}.freeze

def duplicate_cell(outcomes, cases_by_variant, variants, part)
  status, words, summary = DUPLICATE_CELLS.fetch(Interop::Results.duplicate_handling(outcomes, cases_by_variant, part))
  details = [summary.delete('`')] + Interop::Results::DUPLICATES.fetch(part).values.flat_map do |variant|
    cases_by_variant.fetch(variant, []).map do |item|
      outcome = outcomes[item['id']] || { 'status' => 'missing' }
      "#{variants.dig(variant, 'title').to_s.delete('`')}: #{outcome['status']}#{outcome['error'] ? " (#{outcome['error']})" : ''}"
    end
  end
  mark(status, words, title: details.join("\n"))
end

NESTED_CELLS = {
  'verifies' => ['good', 'checks both', 'Unwraps the nested JWT and verifies the inner one too'],
  'rejects' => ['good', 'rejects', 'Rejects a JWT inside a JWT in a normal decode call'],
  'skips_signature' => ['bad', 'skips inner signature', 'Unwraps the nested JWT without checking the inner signature'],
  'unsigned_inner' => ['warn', 'accepts unsigned inner', 'Accepts an inner JWT with "alg":"none"'],
  'opaque' => ['warn', 'any payload', 'Accepts a payload that is not JSON, so it hands back the inner JWT as a string'],
  'unsupported' => ['na', nil, 'Not supported']
}.freeze

NESTED_ORDER = %w[nested nested_bad_inner nested_inner_none opaque_payload].freeze

def nested_cell(outcomes, cases_by_variant, variants)
  status, words, summary = NESTED_CELLS.fetch(Interop::Results.nested_handling(outcomes, cases_by_variant))
  details = [summary] + NESTED_ORDER.first(3).flat_map do |variant|
    cases_by_variant.fetch(variant, []).map do |item|
      outcome = outcomes[item['id']] || { 'status' => 'missing' }
      "#{variants.dig(variant, 'title')}: #{outcome['status']}#{outcome['error'] ? " (#{outcome['error']})" : ''}"
    end
  end
  mark(status, words, title: details.join("\n"))
end

# Odd headers and claims, repeated names and nested JWTs, in one table.
def edge_cases_panel(run, ids, variants, cases_by_variant, versions)
  edge = variants.select { |_, variant| variant['group'] == 'edge' }.keys
  duplicates = variants.any? { |_, variant| variant['group'] == 'duplicates' }
  nested = variants.any? { |_, variant| variant['group'] == 'nested' }
  return nil if edge.empty? && !duplicates && !nested

  opaque = variants['opaque_payload'] || { 'expected' => 'rejected', 'group' => 'nested' }
  rows = ids.map do |id|
    outcomes = run.dig('verified', id)
    cells = edge.map { |key| variant_cell(outcomes, cases_by_variant.fetch(key, []), variants[key]) }
    cells += %w[header payload].map { |part| duplicate_cell(outcomes, cases_by_variant, variants, part) } if duplicates
    cells += [nested_cell(outcomes, cases_by_variant, variants), variant_cell(outcomes, cases_by_variant.fetch('opaque_payload', []), opaque)] if nested
    [library_cell(id, versions[id])] + cells
  end
  headers = ['Library'] + edge.map { |key| inline(variants.dig(key, 'title')) }
  headers += [inline('Two `alg`'), inline('Two `exp`')] if duplicates
  headers += ['JWT inside a JWT', 'Payload not JSON'] if nested

  parts = []
  unless edge.empty?
    parts << '<p>Each library was given JWTs that bend the rules for headers and claims. Each one carries a valid signature.</p>'
    parts << variant_legend(variants, edge)
  end
  if duplicates
    parts << '<h4>Repeated names</h4>'
    parts << '<p>Two HS256 JWTs repeat <code>alg</code> in the header and two repeat <code>exp</code> in the payload, with one copy valid and the other wrong, so the result shows which copy the library used. An expired JWT shows which libraries check <code>exp</code> at all.</p>'
    parts << why(Interop::Results::DUPLICATE_WHY, 'header_names', 'claim_names')
    parts << variant_legend(variants, variants.select { |_, variant| variant['group'] == 'duplicates' }.keys, Interop::Results::DUPLICATE_WHY)
  end
  if nested
    parts << '<h4>A JWT inside a JWT</h4>'
    parts << '<p>HS256 JWTs with <code>cty</code> set to <code>JWT</code> carry another HS256 JWT as their payload, given to each library&#8217;s normal decode call.</p>'
    parts << why(Interop::Results::NESTED_WHY, 'nested')
    parts << variant_legend(variants, NESTED_ORDER, Interop::Results::NESTED_WHY)
  end
  panel('edge-cases', <<~HTML, statuses: statuses(ids, rows))
    #{explained('What each column tests', parts.join("\n"))}
    #{table(headers, rows)}
  HTML
end

def changes_panel(changes, previous, root)
  count = changes ? Interop::Changes.count(changes) : 0
  panel('changes', changes_body(changes, previous, root), tab: 'Changes', badge: count.positive? ? count : nil)
end

def changes_body(changes, previous, root)
  return '<p>This is the first recorded run.</p>' unless changes

  link = "<a href=\"#{root}runs/#{h(previous['run']['slug'])}.html\">#{h(date(previous))}</a>"
  return "<p>Nothing changed since the run on #{link}.</p>" if Interop::Changes.count(changes).zero?

  parts = ["<p>What changed since the run on #{link}.</p>"]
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
      [td(change['library']), td(change['what']), td(word(change['from'])), td(word(change['to']), 'changed')]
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

def github_cell(outcome)
  case outcome&.fetch('status', nil)
  when 'accepted' then mark('good', 'verifies')
  when 'rejected' then mark('bad', 'fails', title: outcome['error'])
  else mark('na')
  end
end

def key_set_cells(library, providers)
  sets = library['sets']
  failed = sets.select { |_, set| set['status'] == 'failed' }
  set_cell = if sets.values.all? { |set| set['status'] == 'unsupported' } then mark('na', title: 'No API for a whole JWK Set')
             elsif failed.empty? then mark('good', "#{sets.size} of #{sets.size}")
             else mark('bad', "#{sets.size - failed.size} of #{sets.size}", title: failed.map { |name, set| "#{name}: #{set['error']}" }.join("\n"))
             end
  signing_failures = sets.sum { |name, set| set['failed'].count { |key| providers.dig(name, key['index'], 'role') == 'signing' } }
  loaded = "#{sets.values.sum { |set| set['loaded'] }} of #{sets.values.sum { |set| set['keys'] }}"
  keys_cell = if signing_failures.zero? then mark('good', loaded)
              else mark('warn', loaded, title: "#{signing_failures} signing keys could not be loaded")
              end
  [set_cell, keys_cell]
end

def failed_keys(keys, providers)
  failures = Hash.new { |hash, key| hash[key] = [] }
  keys['libraries'].each do |id, library|
    Array(library['sets']).each { |name, set| set['failed'].each { |key| failures[[name, key['index']]] << [id, key['error']] } }
  end
  rows = failures.sort_by { |(name, index), _| [name.downcase, index] }.map do |(name, index), by|
    key = providers.dig(name, index) || {}
    label = [key['type'], key['alg'], key['use'] && "use #{key['use']}"].compact.join(' · ')
    ["<th scope=\"row\">#{h(name)}</th>", td(key['kid'] ? "<code>#{h(key['kid'].to_s[0, 24])}</code>" : "key #{index + 1}", html: true),
     td(label, %w[encryption short].include?(key['role']) ? 'na-text' : nil, title: ROLE_NOTES[key['role']]),
     td(by.map(&:first).join(', '), title: by.map { |library, error| "#{library}: #{error}" }.join("\n"))]
  end
  return '' if rows.empty?

  explained("Keys that some libraries could not load (#{rows.size})", table(['Provider', 'Key', 'Type', 'Could not load it'], rows))
end

def providers_table(jwks)
  rows = jwks.map do |provider|
    if provider['error']
      next ["<th scope=\"row\">#{h(provider['provider'])}</th>"] + Array.new(6) { td('–', 'na') } + [mark('bad', 'unreachable', title: provider['error'])]
    end
    types = provider['types'].map do |type, count|
      label = count > 1 ? "#{type} ×#{count}" : type
      (bits = type[/\ARSA (\d+)\z/, 1]) && bits.to_i < 2048 ? "<span class=\"warn\">#{h(label)}</span>" : h(label)
    end.join(', ')
    certificates = provider['certificates'].map { |member, count| "<code>#{h(member)}</code> ×#{count}" }.join(', ')
    extra = provider['extra_members'].map { |member| "<code>#{h(member)}</code>" }.join(', ')
    findings = provider['findings']
    alg = provider['alg'].key?('not set') ? mark('warn', tally(provider['alg'])) : td(tally(provider['alg']))
    ["<th scope=\"row\"><a href=\"#{h(provider['jwks_uri'])}\">#{h(provider['provider'])}</a></th>",
     td(provider['keys']), td(types, html: true), alg, td(tally(provider['use'])), td(certificates.empty? ? '–' : certificates, html: true),
     td(extra.empty? ? '–' : extra, html: true),
     findings.empty? ? mark('good') : mark('warn', findings.first(3).join('; '), title: findings.join("\n"))]
  end
  <<~HTML
    <p>The key sets each provider publishes, found through its OpenID Connect discovery document. ⚠️ marks keys without <code>alg</code>, which leave the algorithm to the JWT or the library, and base64url values with padding or the standard alphabet. Amber key types are RSA keys shorter than 2048 bits. <code>x5c</code> holds a certificate chain, <code>x5t</code> and <code>x5t#S256</code> are certificate thumbprints, and other members are not defined in RFC 7517 or RFC 7518.</p>
    #{why('RSA keys for RS256 and PS256 must be at least 2048 bits. A key without `alg` lets the JWT pick the algorithm, which is how algorithm confusion attacks start.', 'rsa_size')}
    #{table(['Provider', 'Keys', 'Key types', '<code>alg</code>', '<code>use</code>', 'Certificates', 'Other members', 'Encoding'], rows)}
  HTML
end

def real_world_panel(run, ids, versions)
  jwks = run.fetch('jwks')
  provider_details = jwks.empty? ? '' : explained("What the #{jwks.size} identity providers publish", providers_table(jwks))
  return (jwks.empty? ? nil : panel('real-world', provider_details)) unless run['keys'] || run['github_token']

  keys = run['keys'] || { 'providers' => {}, 'libraries' => {} }
  github = run['github_token'] || { 'token' => { 'error' => 'Not checked in this run' }, 'libraries' => {} }
  providers = keys['providers']
  ids = ids.select { |id| keys['libraries'].key?(id) || github['libraries'].key?(id) }
  rows = ids.map do |id|
    library = keys['libraries'][id]
    sets = library && library['status'] == 'supported' ? key_set_cells(library, providers) : [mark('na', title: 'No JWK support'), mark('na')]
    [library_cell(id, versions[id]), github_cell(github['libraries'][id])] + sets
  end
  token = github['token']
  github_text = if token['error'] then "There was no GitHub Actions JWT in this run: #{h(token['error'])}."
                else 'Each library verified a JWT that GitHub Actions issued during the run, against the key set GitHub publishes, checking the issuer and audience where it can. Libraries without JWK support were given the key as a PEM.'
                end
  explanation = <<~HTML
    <p>#{github_text}</p>
    <p>Each library that reads JWKs also loaded the key sets of #{providers.size} identity providers, each set as a whole and each key on its own. A whole set should load even when one key in it is unusual. Encryption keys, RSA keys shorter than 2048 bits, and curves a library does not support may fail on their own.</p>
    #{why('A library that fails on one unusual key cannot verify any JWT from that provider.', 'jwk_set')}
  HTML
  panel('real-world', <<~HTML, statuses: statuses(ids, rows))
    #{explained('How this is tested', explanation)}
    #{table(['Library', 'GitHub JWT', 'Key sets', 'Keys'], rows)}
    #{failed_keys(keys, providers)}
    #{provider_details}
  HTML
end

def outcome_bar(counts)
  total = counts.values.sum
  segments = OUTCOMES.keys.filter_map do |status|
    counts[status] && "<span class=\"#{status}\" style=\"flex-grow: #{counts[status]}\"></span>"
  end
  label = OUTCOMES.filter_map { |status, words| counts[status] && "#{counts[status]} #{words}" }.join(', ')
  "<div class=\"bar\" role=\"img\" aria-label=\"#{h(label)} out of #{total}\">#{segments.join}</div>"
end

def tested(statuses)
  return nil unless statuses

  tested = statuses.reject { |_, status| status == 'na' }
  tested.empty? ? nil : tested
end

def agree(count, singular, plural)
  count == 1 ? singular : plural
end

# A few sentences on how the run went, built from the checks.
def verdict(checks, versions)
  by_id = checks.to_h { |panel| [panel.id, panel.statuses] }.compact
  names = ->(ids) { ids.size <= 5 ? ": #{ids.map { |id| library_name(id, versions[id]) }.join(', ')}" : '' }
  sentences = []
  if (algorithms = tested(by_id['algorithms']))
    working = algorithms.count { |_, status| status == 'good' }
    who = working == algorithms.size ? "All #{algorithms.size} libraries" : "#{working} of #{algorithms.size} libraries"
    sentences << "#{who} sign and verify every algorithm they support and accept what the others sign."
  end
  if (attacks = tested(by_id['attacks']))
    forged = attacks.select { |_, status| status == 'bad' }.keys
    sentences << if forged.empty? then 'None accepts a known forgery.'
                 else "#{forged.size} #{agree(forged.size, 'accepts', 'accept')} a known forgery#{names.call(forged)}."
                 end
  end
  strict = %w[encodings edge-cases signatures].filter_map { |id| tested(by_id[id]) }
  unless strict.empty?
    libraries = strict.flat_map(&:keys).uniq
    lenient = libraries.count { |id| strict.any? { |statuses| statuses[id] == 'warn' } }
    if lenient.positive?
      sentences << "#{lenient} of #{libraries.size} are more lenient or stricter than the RFCs with some unusual input. " \
                   '⚠️ marks that: a difference worth knowing, not a failure.'
    end
  end
  broken = by_id.except('attacks').values.flat_map { |statuses| statuses.select { |_, status| status == 'bad' }.keys }.uniq
  sentences << "#{broken.size} #{agree(broken.size, 'library has', 'libraries have')} a result marked ❌ broken#{names.call(broken)}." unless broken.empty?
  sentences.join(' ')
end

def overview_panel(checks, versions)
  cards = checks.select(&:statuses).map do |panel|
    counts = panel.statuses.values.tally
    words = OUTCOMES.filter_map do |status, label|
      counts[status] && "<li class=\"#{status}-text\">#{SYMBOLS[status]} #{counts[status]} #{label}</li>"
    end
    <<~HTML
      <a class="check" href="##{panel.id}">
      <span class="check-head"><strong>#{h(panel.tab)}</strong><span>#{panel.statuses.size} libraries</span></span>
      <span class="question">#{inline(CHECKS.dig(panel.id, :question))}</span>
      #{outcome_bar(counts)}
      <ul class="counts">#{words.join}</ul>
      </a>
    HTML
  end
  panel('overview', <<~HTML, tab: 'Overview')
    <p class="verdict">#{verdict(checks, versions)}</p>
    <div class="checks">#{cards.join}</div>
  HTML
end

def run_panels(run, previous, changes, root)
  variants = run.fetch('variants')
  cases_by_variant = run.fetch('cases').group_by { |item| item['variant'] }
  versions = run.fetch('libraries').to_h { |library| [library['id'], library] }
  ids = run.fetch('libraries').map { |library| library['id'] }
  verified = ids.select { |id| run.fetch('verified').key?(id) }

  checks = [
    algorithms_panel(run, ids, versions),
    variant_panel('attacks', run, verified, variants, cases_by_variant, versions),
    variant_panel('encodings', run, verified, variants, cases_by_variant, versions),
    edge_cases_panel(run, verified, variants, cases_by_variant, versions),
    variant_panel('signatures', run, verified, variants, cases_by_variant, versions),
    real_world_panel(run, ids, versions)
  ].compact
  [overview_panel(checks, versions), changes_panel(changes, previous, root)] + checks
end

def run_meta(run, root)
  languages = run.fetch('libraries').map { |library| library['language'] }.uniq
  meta = ["<a href=\"#{root}libraries.html\">#{run.fetch('libraries').size} libraries</a> in #{languages.size} languages"]
  meta << "<a href=\"#{h(run.dig('run', 'url'))}\">workflow run</a>" if run.dig('run', 'url')
  meta << "<a href=\"https://github.com/#{REPOSITORY}/commit/#{h(run.dig('run', 'commit'))}\">commit #{h(run.dig('run', 'commit').to_s[0, 7])}</a>" if run.dig('run', 'commit')
  meta << "<a href=\"#{root}data/#{h(run['run']['slug'])}.json\">raw data</a>"
  meta.join(' · ')
end

def run_page(run, previous, changes, root)
  <<~HTML
    <section class="run-head">
    <h1>Results from #{h(date(run))}</h1>
    <p class="meta">#{run_meta(run, root)}</p>
    <p>One earlier run. The <a href="#{root}index.html">front page</a> shows the latest results.</p>
    #{LEGEND}
    </section>
    #{tabbed(run_panels(run, previous, changes, root))}
  HTML
end

def hero(run)
  libraries = run.fetch('libraries').size
  languages = run.fetch('libraries').map { |library| library['language'] }.uniq.size
  <<~HTML
    <section class="hero">
    <h1>Do JWT libraries agree with each other?</h1>
    <p class="lead">Every week this project installs the latest release of #{libraries} JWT libraries in #{languages} languages. Each library verifies what the others sign, and all of them are tried on forgeries, on input that bends the RFCs, and on the keys identity providers publish.</p>
    </section>
  HTML
end

def front_page(run, previous, changes, history)
  <<~HTML
    #{hero(run)}
    <section class="run-head" id="results">
    <h2>Latest results</h2>
    <p class="meta">Run on #{h(date(run))} · #{run_meta(run, '')}</p>
    #{LEGEND}
    </section>
    #{tabbed(run_panels(run, previous, changes, ''))}
    #{history}
  HTML
end

def history_section(entries)
  rows = entries.reverse.map do |entry|
    run = entry['run']
    changes = entry['changes']
    updated = changes ? changes['versions'].map { |change| "#{change['library']} #{change['to'] || 'removed'}" } : []
    [
      "<th scope=\"row\"><a href=\"runs/#{h(run['run']['slug'])}.html\">#{h(date(run))}</a></th>",
      td(run.fetch('libraries').size),
      td(changes ? (updated.empty? ? '–' : updated.join(', ')) : 'first run', 'wrap'),
      td(changes ? changes['behaviour'].size : '–', changes && changes['behaviour'].any? ? 'changed' : nil),
      td(changes ? changes['jwks'].size : '–')
    ]
  end
  <<~HTML
    <section id="history" class="panel standalone">
    <h2>Every run</h2>
    <div class="panel-body">
    <p>All #{entries.size} runs, newest first, with what changed since the run before.</p>
    #{table(['Run', 'Libraries', 'Library updates', 'Behaviour changes', 'Provider key changes'], rows, classes: 'tall')}
    </div>
    </section>
  HTML
end

def package_link(id)
  source = Interop::LIBRARIES[id]
  return nil unless source

  label, url = REGISTRIES[source['registry']]
  return h(source['package']) unless url

  path = source['registry'] == 'maven' ? source['package'].tr(':', '/') : source['package']
  "<a href=\"#{h(format(url, path))}\">#{h(label)}: #{h(source['package'])}</a>"
end

# Where a library did not do what the RFCs require, with links to those checks filtered to it.
def library_findings(id, checks)
  by_status = checks.group_by { |panel| panel.statuses.fetch(id, 'na') }
  link = ->(panel) { "<a href=\"index.html?library=#{CGI.escape(id)}##{panel.id}\">#{h(panel.tab)}</a>" }
  items = []
  items << "<li class=\"bad-text\">❌ Broken in #{by_status['bad'].map(&link).join(', ')}</li>" if by_status['bad']
  items << "<li class=\"warn-text\">⚠️ More lenient or stricter in #{by_status['warn'].map(&link).join(', ')}</li>" if by_status['warn']
  items << '<li class="good-text">✅ As the RFCs require in every check</li>' if items.empty? && by_status['good']
  items << '<li class="na-text">– Not tested in this run</li>' if items.empty?
  "<ul class=\"findings\">#{items.join}</ul>"
end

def libraries_page(run, panels)
  checks = panels.select { |panel| CHECKS.key?(panel.id) && panel.statuses }
  groups = run.fetch('libraries').group_by { |library| language(library['id'], library) }.sort_by { |name, _| name.downcase.delete('.') }
  sections = groups.map do |name, libraries|
    cards = libraries.sort_by { |library| library_name(library['id'], library).downcase }.map do |library|
      id = library['id']
      url = Interop::LIBRARY_URLS[id]
      title = url ? "<a href=\"#{h(url)}\">#{h(library_name(id, library))}</a>" : h(library_name(id, library))
      details = [package_link(id), library['released'] && "<span class=\"nowrap\">released #{h(library['released'])}</span>"].compact.join(' · ')
      <<~HTML
        <article class="library" data-library="#{h(id)}" data-search="#{h(search_text(id, library))}">
        <h3>#{title} <span class="version">#{h(library['version'])}</span></h3>
        <p class="package">#{details}</p>
        #{library_findings(id, checks)}
        </article>
      HTML
    end
    <<~HTML
      <section class="language" data-group>
      <h2>#{logo(language_key(libraries.first['id'], libraries.first), 24, alt: '')}#{h(name)} <span class="count">#{libraries.size}</span></h2>
      <div class="libraries">#{cards.join}</div>
      </section>
    HTML
  end
  <<~HTML
    <section class="run-head">
    <h1>Libraries</h1>
    <p class="lead">The #{run.fetch('libraries').size} libraries in the latest run, by language. Each one shows the checks where it did not do what the RFCs require.</p>
    </section>
    #{filter_box('Filter, e.g. python or jose')}
    #{sections.join}
  HTML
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
previous = entries[-2]&.dig('run')
File.write(File.join(output, 'index.html'),
           layout(title: 'JWT interop', root: '', current: 'latest',
                  body: front_page(latest['run'], previous, latest['changes'], history_section(entries))))
File.write(File.join(output, 'libraries.html'),
           layout(title: 'JWT interop libraries', root: '', current: 'libraries',
                  body: libraries_page(latest['run'], run_panels(latest['run'], previous, latest['changes'], ''))))
File.write(File.join(output, 'history.html'),
           layout(title: 'JWT interop history', root: '', head: '<meta http-equiv="refresh" content="0; url=index.html#history">',
                  body: '<p>The history of every run is now on the <a href="index.html#history">front page</a>.</p>'))
File.write(File.join(output, 'data', 'latest.json'), JSON.generate(latest['run']))
File.write(File.join(output, 'data', 'index.json'), JSON.pretty_generate(entries.map { |entry| entry['run'].slice('generated_at', 'run') }))

puts "Built #{entries.size} runs into #{output}"
