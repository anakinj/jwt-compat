# frozen_string_literal: true

require_relative '../lib/interop/results'

work = ARGV.fetch(0, 'work')
output = ARGV.fetch(1, File.join(work, 'results.json'))

run = {
  'id' => ENV.fetch('GITHUB_RUN_ID', nil),
  'url' => (ENV['GITHUB_RUN_ID'] && "#{ENV.fetch('GITHUB_SERVER_URL', 'https://github.com')}/#{ENV.fetch('GITHUB_REPOSITORY')}/actions/runs/#{ENV.fetch('GITHUB_RUN_ID')}"),
  'commit' => ENV.fetch('GITHUB_SHA', nil),
  'event' => ENV.fetch('GITHUB_EVENT_NAME', 'local')
}.compact

generated_at = ENV['RESULTS_GENERATED_AT'] ? Time.iso8601(ENV.fetch('RESULTS_GENERATED_AT')).utc : Time.now.utc

File.write(output, JSON.pretty_generate(Interop::Results.build(work, run: run, generated_at: generated_at)))
puts "Wrote #{output}"
