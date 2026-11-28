# frozen_string_literal: true

require 'json'
require 'time'
require_relative 'libraries'

module Interop
  # Builds a structured summary of one run from the work directory
  module Results
    SCHEMA = 1

    VARIANTS = {
      'canonical' => {
        'group' => 'normal', 'title' => 'Normal token', 'expected' => 'accepted',
        'description' => 'base64url without padding, as RFC 7515 requires'
      },
      'padded_signature' => {
        'group' => 'encoding', 'title' => 'Padded signature', 'expected' => 'rejected',
        'description' => 'the normal token with `=` padding added to the signature'
      },
      'standard_alphabet_signature' => {
        'group' => 'encoding', 'title' => '`+` `/` in signature', 'expected' => 'rejected',
        'description' => 'the normal token with `-` and `_` in the signature replaced by `+` and `/`'
      },
      'padded_everywhere' => {
        'group' => 'encoding', 'title' => 'Padding everywhere', 'expected' => 'rejected',
        'description' => 'base64url with padding in all three parts, signed over the padded parts. AWS Application Load ' \
                         'Balancer issues tokens like this, and it is what `Base64.urlsafe_encode64` in Ruby and ' \
                         '`base64.urlsafe_b64encode` in Python produce by default'
      },
      'standard_base64_everywhere' => {
        'group' => 'encoding', 'title' => 'Standard Base64 everywhere', 'expected' => 'rejected',
        'description' => 'standard Base64 with padding in all three parts, signed over those parts'
      },
      'unknown_crit' => {
        'group' => 'edge', 'title' => 'Unknown `crit`', 'expected' => 'rejected',
        'description' => 'an HS256 token whose `crit` header lists an extension nobody understands. RFC 7515 says it must be rejected'
      },
      'alg_case' => {
        'group' => 'edge', 'title' => '`alg` in other case', 'expected' => 'rejected',
        'description' => '`hs256` instead of `HS256`, and `ED25519` instead of `Ed25519`. Algorithm names are case-sensitive'
      },
      'high_s' => {
        'group' => 'edge', 'title' => 'ECDSA high S', 'expected' => 'accepted',
        'description' => 'an ES256 signature using the larger of the two valid `s` values, which is the same signature written differently'
      },
      'der_signature' => {
        'group' => 'edge', 'title' => 'ECDSA DER signature', 'expected' => 'rejected',
        'description' => 'an ES256 signature in DER encoding instead of the fixed-length `r` and `s` that RFC 7518 requires'
      },
      'pss_salt_zero' => {
        'group' => 'edge', 'title' => 'PS256 without salt', 'expected' => 'rejected',
        'description' => 'a PS256 signature with an empty salt. RFC 7518 requires a salt as long as the hash'
      },
      'pss_salt_max' => {
        'group' => 'edge', 'title' => 'PS256 longest salt', 'expected' => 'rejected',
        'description' => 'a PS256 signature with the longest possible salt'
      }
    }.freeze

    class << self
      def build(work, run: {}, generated_at: Time.now.utc)
        input = read(File.join(work, 'input.json')) || raise("#{work}/input.json is missing")
        verify = read(File.join(work, 'verify.json')) || { 'tokens' => [] }
        produced = read_all(File.join(work, 'produced', '*.json'))
        verified = read_all(File.join(work, 'verified', '*.json'))
        jwks = read(File.join(work, 'jwks.json'))

        {
          'schema' => SCHEMA,
          'generated_at' => generated_at.iso8601,
          'run' => run.merge('slug' => slug(generated_at, run['id'])),
          'algorithms' => input.fetch('algorithms'),
          'variants' => VARIANTS.select { |variant, _| input.fetch('cases').any? { |item| item['variant'] == variant } },
          'cases' => input.fetch('cases').map { |item| item.slice('id', 'alg', 'variant') },
          'libraries' => libraries(produced, verified),
          'produced' => produced_summary(produced),
          'token_stats' => token_stats(produced),
          'verified' => verified_summary(input.fetch('cases'), verified),
          'cross' => cross_summary(verify.fetch('tokens'), verified),
          'jwks' => jwks_summary(jwks)
        }
      end

      def slug(time, id)
        [time.strftime('%Y%m%d-%H%M%S'), id].compact.join('-')
      end

      private

      def read(path)
        File.exist?(path) ? JSON.parse(File.read(path)) : nil
      end

      def read_all(pattern)
        Dir[pattern].sort.map { |path| JSON.parse(File.read(path)) }
      end

      def library_id(result, library)
        "#{result.fetch('language')}/#{library.fetch('name')}"
      end

      def libraries(produced, verified)
        (produced + verified).flat_map do |result|
          result.fetch('libraries').map do |library|
            id = library_id(result, library)
            { 'id' => id, 'language' => result.fetch('language'), 'name' => library.fetch('name'),
              'version' => library.fetch('version').to_s, 'url' => LIBRARY_URLS[id] }
          end
        end.uniq { |library| library['id'] }.sort_by { |library| library['id'] }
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

      def produced_summary(produced)
        produced.flat_map do |result|
          result.fetch('libraries').map do |library|
            algorithms = {}
            Array(library['unsupported']).each { |alg| algorithms[alg] = { 'status' => 'unsupported' } }
            library.fetch('errors', {}).each { |alg, error| algorithms[alg] = { 'status' => 'error', 'error' => error.to_s[0, 200] } }
            library.fetch('tokens', {}).each do |alg, tokens|
              issues = tokens.flat_map { |token| token_issues(token, alg) }.uniq
              algorithms[alg] = issues.empty? ? { 'status' => 'ok' } : { 'status' => 'issues', 'issues' => issues }
            end
            [library_id(result, library), algorithms]
          end
        end.to_h
      end

      def token_stats(produced)
        tokens = produced.flat_map { |result| result.fetch('libraries').flat_map { |library| library.fetch('tokens', {}).values.flatten } }
        { 'total' => tokens.size, 'with_url_characters' => tokens.count { |token| token.match?(/[-_]/) } }
      end

      def state(result)
        return 'missing' if result.nil?
        return 'unsupported' if result['unsupported']

        result['ok'] ? 'accepted' : 'rejected'
      end

      def verified_summary(cases, verified)
        verified.flat_map do |result|
          result.fetch('libraries').map do |library|
            results = library.fetch('results')
            outcomes = cases.to_h do |item|
              outcome = { 'status' => state(results[item['id']]) }
              outcome['error'] = results.dig(item['id'], 'error').to_s[0, 200] if outcome['status'] == 'rejected'
              [item['id'], outcome]
            end
            [library_id(result, library), outcomes]
          end
        end.to_h
      end

      def cross_summary(tokens, verified)
        library_tokens = tokens.select { |token| token['source'] == 'library' }
        verified.flat_map do |result|
          result.fetch('libraries').map do |library|
            results = library.fetch('results')
            supported = library_tokens.reject { |token| %w[missing unsupported].include?(state(results[token['id']])) }
            failed = supported.reject { |token| state(results[token['id']]) == 'accepted' }
            failures = failed.map do |token|
              { 'producer' => token['producer'], 'alg' => token['alg'], 'error' => results.dig(token['id'], 'error').to_s[0, 200] }
            end.uniq { |failure| [failure['producer'], failure['alg'], failure['error']] }
            [library_id(result, library), { 'verified' => supported.size - failed.size, 'total' => supported.size, 'failures' => failures }]
          end
        end.to_h
      end

      def jwks_summary(jwks)
        return [] unless jwks

        jwks.fetch('providers').map do |provider|
          next provider.slice('provider', 'issuer', 'error') if provider['error']

          keys = provider.fetch('key_details', [])
          {
            'provider' => provider['provider'],
            'issuer' => provider['issuer'],
            'jwks_uri' => provider['jwks_uri'],
            'keys' => keys.size,
            'types' => keys.map { |key| key['type'] }.tally,
            'small_rsa' => keys.count { |key| (bits = key['type'][/\ARSA (\d+)\z/, 1]) && bits.to_i < 2048 },
            'alg' => keys.map { |key| key['alg'] || 'not set' }.tally,
            'use' => keys.map { |key| key['use'] || 'not set' }.tally,
            'certificates' => %w[x5c x5t x5t#S256].to_h { |member| [member, keys.count { |key| key['members'].include?(member) }] }
                                                   .select { |_, count| count.positive? },
            'extra_members' => (keys.flat_map { |key| key['extra_members'] } + (keys.any? { |key| key['key_ops'] } ? ['key_ops'] : [])).uniq,
            'findings' => provider['findings']
          }
        end
      end
    end
  end
end
