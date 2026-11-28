# frozen_string_literal: true

require 'json'

work = ARGV.fetch(0, 'work')
samples_per_algorithm = Integer(ENV.fetch('SAMPLES', '3'))

input = JSON.parse(File.read(File.join(work, 'input.json')))
tokens = input.fetch('cases').dup

Dir[File.join(work, 'produced', '*.json')].sort.each do |path|
  produced = JSON.parse(File.read(path))
  produced.fetch('libraries').each do |library|
    producer = "#{produced.fetch('language')}/#{library.fetch('name')}"
    library.fetch('tokens').each do |alg, list|
      list.first(samples_per_algorithm).each_with_index do |token, index|
        tokens << { 'id' => "#{producer} #{alg} #{index}", 'source' => 'library', 'producer' => producer, 'alg' => alg, 'token' => token }
      end
    end
  end
end

File.write(File.join(work, 'verify.json'), JSON.pretty_generate('tokens' => tokens))
puts "Wrote #{tokens.size} tokens to verify to #{File.join(work, 'verify.json')}"
