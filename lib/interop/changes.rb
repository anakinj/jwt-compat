# frozen_string_literal: true

module Interop
  # Compares two runs and lists what changed between them
  module Changes
    class << self
      def between(previous, current)
        return nil unless previous

        {
          'versions' => versions(previous, current),
          'behaviour' => produced(previous, current) + verified(previous, current) + cross(previous, current) +
                         github(previous, current) + keysets(previous, current),
          'jwks' => jwks(previous, current)
        }
      end

      def count(changes)
        return 0 unless changes

        changes.values.sum(&:size)
      end

      private

      def versions(previous, current)
        before = previous.fetch('libraries').to_h { |library| [library['id'], library['version']] }
        after = current.fetch('libraries').to_h { |library| [library['id'], library['version']] }
        changes = after.filter_map do |id, version|
          if !before.key?(id) then { 'library' => id, 'from' => nil, 'to' => version }
          elsif before[id] != version then { 'library' => id, 'from' => before[id], 'to' => version }
          end
        end
        changes + (before.keys - after.keys).map { |id| { 'library' => id, 'from' => before[id], 'to' => nil } }
      end

      def produced(previous, current)
        current.fetch('produced').flat_map do |id, by_algorithm|
          by_algorithm.filter_map do |alg, entry|
            before = previous.dig('produced', id, alg, 'status')
            next if before.nil? || before == entry['status']

            { 'library' => id, 'what' => "signing #{alg}", 'from' => before, 'to' => entry['status'] }
          end
        end
      end

      def verified(previous, current)
        titles = current.fetch('variants').transform_values { |variant| variant['title'] }
        cases = current.fetch('cases').to_h { |item| [item['id'], item] }
        current.fetch('verified').flat_map do |id, outcomes|
          outcomes.filter_map do |case_id, outcome|
            before = previous.dig('verified', id, case_id, 'status')
            next if before.nil? || before == outcome['status'] || [before, outcome['status']].include?('missing')

            item = cases.fetch(case_id)
            { 'library' => id, 'what' => "#{titles.fetch(item['variant'], item['variant'])} (#{item['alg']})",
              'from' => before, 'to' => outcome['status'] }
          end
        end
      end

      def cross(previous, current)
        current.fetch('cross').filter_map do |id, summary|
          before = previous.dig('cross', id)
          next if before.nil?

          from = before.fetch('failures').map { |failure| "#{failure['producer']} #{failure['alg']}" }.uniq.sort
          to = summary.fetch('failures').map { |failure| "#{failure['producer']} #{failure['alg']}" }.uniq.sort
          next if from == to

          { 'library' => id, 'what' => 'tokens from other libraries',
            'from' => from.empty? ? 'all verified' : "fails #{from.join(', ')}",
            'to' => to.empty? ? 'all verified' : "fails #{to.join(', ')}" }
        end
      end

      def github(previous, current)
        current.dig('github_token', 'libraries').to_h.filter_map do |id, outcome|
          before = previous.dig('github_token', 'libraries', id, 'status')
          next if before.nil? || before == outcome['status'] || [before, outcome['status']].include?('missing')

          { 'library' => id, 'what' => 'GitHub Actions token', 'from' => before, 'to' => outcome['status'] }
        end
      end

      def keysets(previous, current)
        current.dig('keys', 'libraries').to_h.flat_map do |id, library|
          library.fetch('sets', {}).filter_map do |provider, set|
            before = previous.dig('keys', 'libraries', id, 'sets', provider, 'status')
            next unless %w[loaded failed].include?(before) && %w[loaded failed].include?(set['status']) && before != set['status']

            { 'library' => id, 'what' => "JWKS from #{provider}", 'from' => before, 'to' => set['status'] }
          end
        end
      end

      def jwks(previous, current)
        before = previous.fetch('jwks').to_h { |provider| [provider['provider'], provider] }
        current.fetch('jwks').flat_map do |provider|
          old = before[provider['provider']]
          next [] if old.nil? || old['error'] || provider['error']

          changes = []
          changes << { 'provider' => provider['provider'], 'what' => 'keys', 'from' => old['keys'], 'to' => provider['keys'] } if old['keys'] != provider['keys']
          %w[types alg use certificates].each do |field|
            next if old[field].keys.sort == provider[field].keys.sort

            changes << { 'provider' => provider['provider'], 'what' => field, 'from' => old[field].keys.sort, 'to' => provider[field].keys.sort }
          end
          %w[extra_members findings].each do |field|
            next if old[field].sort == provider[field].sort

            changes << { 'provider' => provider['provider'], 'what' => field, 'from' => old[field], 'to' => provider[field] }
          end
          changes
        end
      end
    end
  end
end
