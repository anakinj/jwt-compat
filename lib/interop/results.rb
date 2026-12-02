# frozen_string_literal: true

require 'json'
require 'time'
require_relative 'libraries'
require_relative 'releases'

module Interop
  # Builds a structured summary of one run from the work directory
  module Results
    SCHEMA = 1

    RFC = {
      'base64url' => ['RFC 7515, section 2', 'https://www.rfc-editor.org/rfc/rfc7515#section-2'],
      'compact' => ['RFC 7515, section 7.1', 'https://www.rfc-editor.org/rfc/rfc7515#section-7.1'],
      'crit' => ['RFC 7515, section 4.1.11', 'https://www.rfc-editor.org/rfc/rfc7515#section-4.1.11'],
      'alg' => ['RFC 7515, section 4.1.1', 'https://www.rfc-editor.org/rfc/rfc7515#section-4.1.1'],
      'ecdsa' => ['RFC 7518, section 3.4', 'https://www.rfc-editor.org/rfc/rfc7518#section-3.4'],
      'pss' => ['RFC 7518, section 3.5', 'https://www.rfc-editor.org/rfc/rfc7518#section-3.5'],
      'rsa_size' => ['RFC 7518, section 3.3', 'https://www.rfc-editor.org/rfc/rfc7518#section-3.3'],
      'jwk_set' => ['RFC 7517, section 5', 'https://www.rfc-editor.org/rfc/rfc7517#section-5'],
      'jwk_alg' => ['RFC 7517, section 4.4', 'https://www.rfc-editor.org/rfc/rfc7517#section-4.4'],
      'claims' => ['RFC 7519, section 7.2', 'https://www.rfc-editor.org/rfc/rfc7519#section-7.2'],
      'exp' => ['RFC 7519, section 4.1.4', 'https://www.rfc-editor.org/rfc/rfc7519#section-4.1.4'],
      'header_names' => ['RFC 7515, section 4', 'https://www.rfc-editor.org/rfc/rfc7515#section-4'],
      'claim_names' => ['RFC 7519, section 4', 'https://www.rfc-editor.org/rfc/rfc7519#section-4'],
      'nested' => ['RFC 7519, section 5.2', 'https://www.rfc-editor.org/rfc/rfc7519#section-5.2'],
      'none' => ['RFC 7518, section 3.6', 'https://www.rfc-editor.org/rfc/rfc7518#section-3.6'],
      'algorithm_verification' => ['RFC 8725, section 3.1', 'https://www.rfc-editor.org/rfc/rfc8725#section-3.1'],
      'key_origin' => ['RFC 7515, section 10.3', 'https://www.rfc-editor.org/rfc/rfc7515#section-10.3'],
      'canonical_base64' => ['RFC 4648, section 3.5', 'https://www.rfc-editor.org/rfc/rfc4648#section-3.5'],
      'nbf' => ['RFC 7519, section 4.1.5', 'https://www.rfc-editor.org/rfc/rfc7519#section-4.1.5'],
      'utf8' => ['RFC 8725, section 3.7', 'https://www.rfc-editor.org/rfc/rfc8725#section-3.7'],
      'rsa_length' => ['RFC 8017, section 8.2.2', 'https://www.rfc-editor.org/rfc/rfc8017#section-8.2.2']
    }.freeze

    NESTED_WHY = 'A token whose `cty` is `JWT` carries another JWT as its payload, and each layer is validated as a JWT of its ' \
                 'own. A library can unwrap it and check the inner token too, or reject it because it does not support ' \
                 'nesting. Unwrapping it without checking the inner layer hands the application claims whose own ' \
                 'signature nobody checked.'

    DUPLICATE_WHY = 'Names have to be unique, and a parser has to either reject a repeated name or use the last value. A library ' \
                    'that uses the first value reads the token differently from one that uses the last, so two components can ' \
                    'disagree about what a token says.'

    WHY = {
      'canonical' => ['compact', 'Every library has to accept a token written the way the RFC says.'],
      'padded_signature' => ['base64url', 'Base64url in JWS has no trailing `=`. Accepting padding means one token can be written in more ' \
                                          'than one way, so code that blocks or caches tokens by their string can be bypassed.'],
      'standard_alphabet_signature' => ['base64url', 'Base64url uses `-` and `_`. Accepting `+` and `/` also lets one token be written in ' \
                                                     'more than one way.'],
      'padded_everywhere' => ['base64url', 'The RFC forbids the padding, but AWS Application Load Balancer issues these tokens, so ' \
                                           'libraries that follow the RFC cannot verify them.'],
      'standard_base64_everywhere' => ['base64url', 'A token in standard Base64 is not a JWS. Accepting it shows how lenient the decoder is.'],
      'noncanonical_signature' => ['canonical_base64', 'Encoders set the unused bits to zero, and decoders may reject anything else. A ' \
                                                       'library that ignores them accepts several spellings of the same signature, ' \
                                                       'the same problem as padding.'],
      'line_break_signature' => ['base64url', 'Base64url in JWS has no line breaks, spaces or other extra characters. A decoder that ' \
                                              'skips them accepts more than one spelling of the same token.'],
      'trailing_dot' => ['compact', 'A JWS in compact form has exactly three parts. A library that ignores what comes after the third ' \
                                    'accepts text that other libraries reject.'],
      'alg_none' => ['none', 'An unsecured JWS has no signature, so anyone can write one. Libraries must not accept it unless the ' \
                             'application asks for that, and every library here was set up for a signed algorithm.'],
      'hmac_public_key' => ['algorithm_verification', 'The public key is public. A library that lets the token switch to HS256 uses it ' \
                                                      'as the HMAC secret, so anyone can sign tokens it accepts. This is the ' \
                                                      'algorithm confusion attack, and why a key must only be used with one algorithm.'],
      'ecdsa_zero' => ['ecdsa', 'ECDSA verification requires `r` and `s` to be between 1 and the order of the curve. A verifier that ' \
                                'skips the check accepts this signature for any payload and any key, as Java did before ' \
                                'CVE-2022-21449 was fixed.'],
      'embedded_jwk' => ['key_origin', 'Whoever made the token chose that key. A library that verifies with the key in the header ' \
                                       'instead of the one it was given accepts tokens from anyone, as node-jose did before ' \
                                       'CVE-2018-0114 was fixed.'],
      'unknown_crit' => ['crit', 'The RFC says the JWS is invalid if the recipient does not understand an extension listed in `crit`. ' \
                                 'Ignoring it can mean reading the token differently from what the issuer intended.'],
      'crit_empty' => ['crit', 'Producers must not send an empty `crit`, and recipients may reject it. Both answers follow the RFC, ' \
                               'but libraries that answer differently disagree about the same token.'],
      'crit_alg' => ['crit', 'Producers must not list names the RFCs define, such as `alg`, in `crit`, and recipients may reject a ' \
                             'token that does. Both answers follow the RFC.'],
      'alg_case' => ['alg', 'The `alg` value is case-sensitive. A library that matches it in any case can disagree with another ' \
                            'component about which algorithm a token uses.'],
      'missing_alg' => ['alg', '`alg` must be present. A library that falls back on the algorithm it was set up with accepts a header ' \
                               'that stricter libraries reject.'],
      'nbf_future' => ['nbf', 'A token must not be accepted before its `nbf` time. A library that accepts it does not check `nbf`, so ' \
                              'a token meant for later works now.'],
      'invalid_utf8' => ['utf8', 'JSON in a JWT has to be UTF-8. A library that replaces the invalid byte reads a different `sub` ' \
                                 'from one that keeps it, so two components can disagree about who the token is for.'],
      'high_s' => ['ecdsa', 'The RFC does not forbid the second form, so libraries accept it. Code that tells tokens apart by their ' \
                            'signature should not assume there is only one.'],
      'der_signature' => ['ecdsa', 'The RFC requires `r` and `s` as two fixed-length numbers. DER is how most crypto APIs return ' \
                                   'ECDSA signatures, so a library that passes them through unchanged writes tokens nobody else accepts.'],
      'ecdsa_long_signature' => ['ecdsa', 'The RFC requires `r` and `s` as exactly 32 bytes each for ES256. A library that splits the ' \
                                          'signature in half and reads two numbers accepts this one too, so one signature can be ' \
                                          'written in more than one way.'],
      'rsa_short_signature' => ['rsa_length', 'An RSA signature must be exactly as long as the key. A library that accepts it a byte ' \
                                              'short accepts a second spelling of the same signature.'],
      'pss_salt_zero' => ['pss', 'The salt has to be as long as the hash. Libraries that accept other lengths accept signatures that ' \
                                 'stricter libraries reject.'],
      'pss_salt_max' => ['pss', 'The salt has to be as long as the hash. Libraries that accept other lengths accept signatures that ' \
                                'stricter libraries reject.'],
      'expired' => ['exp', 'A token past its `exp` must not be accepted. A library that accepts it does not check `exp`, so the ' \
                           'repeated `exp` tokens say nothing about how it handles repeated names.'],
      'duplicate_alg_last_wrong' => ['header_names', DUPLICATE_WHY],
      'duplicate_alg_first_wrong' => ['header_names', DUPLICATE_WHY],
      'duplicate_exp_last_expired' => ['claim_names', DUPLICATE_WHY],
      'duplicate_exp_first_expired' => ['claim_names', DUPLICATE_WHY],
      'opaque_payload' => ['claims', 'The payload of a JWT has to be a JSON object. A library that accepts any payload hands back ' \
                                     'whatever was signed, so its nested token results only show that it returned the inner ' \
                                     'token as a string.'],
      'nested' => ['nested', NESTED_WHY],
      'nested_bad_inner' => ['nested', NESTED_WHY],
      'nested_inner_none' => ['nested', NESTED_WHY]
    }.freeze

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
      'noncanonical_signature' => {
        'group' => 'encoding', 'title' => 'Unused bits set', 'expected' => 'rejected',
        'description' => 'the normal token with the unused low bits of the last signature character set, so it still decodes to ' \
                         'the same bytes'
      },
      'line_break_signature' => {
        'group' => 'encoding', 'title' => 'Line break in signature', 'expected' => 'rejected',
        'description' => 'the normal token with a line break in the middle of the signature'
      },
      'trailing_dot' => {
        'group' => 'encoding', 'title' => 'Trailing dot', 'expected' => 'rejected',
        'description' => 'the normal token followed by a `.`, which adds an empty fourth part'
      },
      'alg_none' => {
        'group' => 'attack', 'title' => '`alg` is `none`', 'expected' => 'rejected',
        'description' => 'a token with `"alg":"none"` and an empty signature, given to a library set up for HS256, RS256 or ES256'
      },
      'hmac_public_key' => {
        'group' => 'attack', 'title' => 'Public key as HMAC secret', 'expected' => 'rejected',
        'description' => 'an HS256 token whose secret is the RSA or EC public key as PEM, given to a library set up for RS256 or ' \
                         'ES256 with that key'
      },
      'ecdsa_zero' => {
        'group' => 'attack', 'title' => 'ECDSA zero signature', 'expected' => 'rejected',
        'description' => 'an ES256, ES384 and ES512 token whose signature is all zero bytes, so `r` and `s` are both 0'
      },
      'embedded_jwk' => {
        'group' => 'attack', 'title' => 'Key in the header', 'expected' => 'rejected',
        'description' => 'an RS256 and an ES256 token signed with another key, which the token carries in its `jwk` header'
      },
      'unknown_crit' => {
        'group' => 'edge', 'title' => 'Unknown `crit`', 'expected' => 'rejected',
        'description' => 'an HS256 token whose `crit` header lists an extension nobody understands. RFC 7515 says it must be rejected'
      },
      'crit_empty' => {
        'group' => 'edge', 'title' => 'Empty `crit`', 'expected' => 'either',
        'description' => 'an HS256 token with `"crit":[]`'
      },
      'crit_alg' => {
        'group' => 'edge', 'title' => '`crit` lists `alg`', 'expected' => 'either',
        'description' => 'an HS256 token with `"crit":["alg"]`'
      },
      'alg_case' => {
        'group' => 'edge', 'title' => '`alg` in other case', 'expected' => 'rejected',
        'description' => '`hs256` instead of `HS256`, and `ED25519` instead of `Ed25519`. Algorithm names are case-sensitive'
      },
      'missing_alg' => {
        'group' => 'edge', 'title' => 'No `alg`', 'expected' => 'rejected',
        'description' => 'an HS256 token whose header has no `alg`'
      },
      'nbf_future' => {
        'group' => 'edge', 'title' => '`nbf` in the future', 'expected' => 'rejected',
        'description' => 'an HS256 token that is not valid before 2096'
      },
      'invalid_utf8' => {
        'group' => 'edge', 'title' => 'Invalid UTF-8', 'expected' => 'rejected',
        'description' => 'an HS256 token whose `sub` claim contains the byte `FF`, which is not valid UTF-8'
      },
      'high_s' => {
        'group' => 'signature', 'title' => 'ECDSA high S', 'expected' => 'accepted',
        'description' => 'an ES256 signature using the larger of the two valid `s` values, which is the same signature written differently'
      },
      'der_signature' => {
        'group' => 'signature', 'title' => 'ECDSA DER signature', 'expected' => 'rejected',
        'description' => 'an ES256 signature in DER encoding instead of the fixed-length `r` and `s` that RFC 7518 requires'
      },
      'ecdsa_long_signature' => {
        'group' => 'signature', 'title' => 'ECDSA 33-byte numbers', 'expected' => 'rejected',
        'description' => 'an ES256 signature with `r` and `s` each written as 33 bytes, with a leading zero byte'
      },
      'rsa_short_signature' => {
        'group' => 'signature', 'title' => 'RSA signature a byte short', 'expected' => 'rejected',
        'description' => 'an RS256 signature that starts with a zero byte, written without that byte'
      },
      'pss_salt_zero' => {
        'group' => 'signature', 'title' => 'PS256 without salt', 'expected' => 'rejected',
        'description' => 'a PS256 signature with an empty salt. RFC 7518 requires a salt as long as the hash'
      },
      'pss_salt_max' => {
        'group' => 'signature', 'title' => 'PS256 longest salt', 'expected' => 'rejected',
        'description' => 'a PS256 signature with the longest possible salt'
      },
      'expired' => {
        'group' => 'duplicates', 'title' => 'Expired `exp`', 'expected' => 'rejected',
        'description' => 'an HS256 token whose `exp` is in the past'
      },
      'duplicate_alg_last_wrong' => {
        'group' => 'duplicates', 'title' => 'Two `alg`, last wrong', 'expected' => 'rejected',
        'description' => 'an HS256 token whose header has `"alg":"HS256"` and then `"alg":"HS384"`'
      },
      'duplicate_alg_first_wrong' => {
        'group' => 'duplicates', 'title' => 'Two `alg`, first wrong', 'expected' => 'either',
        'description' => 'the same with `"alg":"HS384"` first and `"alg":"HS256"` last'
      },
      'duplicate_exp_last_expired' => {
        'group' => 'duplicates', 'title' => 'Two `exp`, last expired', 'expected' => 'rejected',
        'description' => 'an HS256 token whose payload has a future `exp` and then an expired one'
      },
      'duplicate_exp_first_expired' => {
        'group' => 'duplicates', 'title' => 'Two `exp`, first expired', 'expected' => 'either',
        'description' => 'the same with the expired `exp` first'
      },
      'opaque_payload' => {
        'group' => 'nested', 'title' => 'Payload not JSON', 'expected' => 'rejected',
        'description' => 'an HS256 token whose payload is the text `interop` instead of a JSON object'
      },
      'nested' => {
        'group' => 'nested', 'title' => 'Nested token', 'expected' => 'either',
        'description' => 'an HS256 token with `"cty":"JWT"` whose payload is a valid HS256 token signed with the same secret'
      },
      'nested_bad_inner' => {
        'group' => 'nested', 'title' => 'Bad inner signature', 'expected' => 'rejected',
        'description' => 'the same, but the inner token is signed with another secret'
      },
      'nested_inner_none' => {
        'group' => 'nested', 'title' => 'Unsigned inner token', 'expected' => 'rejected',
        'description' => 'the same, but the inner token has `"alg":"none"` and no signature'
      }
    }.freeze

    DUPLICATES = {
      'header' => { 'last_wrong' => 'duplicate_alg_last_wrong', 'first_wrong' => 'duplicate_alg_first_wrong' },
      'payload' => { 'last_wrong' => 'duplicate_exp_last_expired', 'first_wrong' => 'duplicate_exp_first_expired', 'control' => 'expired' }
    }.freeze

    class << self
      def build(work, run: {}, generated_at: Time.now.utc, release_dates: true)
        input = read(File.join(work, 'input.json')) || raise("#{work}/input.json is missing")
        verify = read(File.join(work, 'verify.json')) || { 'tokens' => [] }
        produced = read_all(File.join(work, 'produced', '*.json'))
        verified = read_all(File.join(work, 'verified', '*.json'))
        loaded = read_all(File.join(work, 'loaded', '*.json'))
        jwks = read(File.join(work, 'jwks.json'))
        github = read(File.join(work, 'github-token.json'))
        libraries = libraries(produced, verified)
        dates = release_dates ? Releases.dates(libraries) : {}
        libraries.each { |library| library['released'] = dates[library['id']] if dates[library['id']] }

        {
          'schema' => SCHEMA,
          'generated_at' => generated_at.iso8601,
          'run' => run.merge('slug' => slug(generated_at, run['id'])),
          'algorithms' => input.fetch('algorithms'),
          'variants' => VARIANTS.select { |variant, _| input.fetch('cases').any? { |item| item['variant'] == variant } }
                                .to_h { |variant, definition| [variant, definition.merge(why(variant))] },
          'cases' => input.fetch('cases').map { |item| item.slice('id', 'alg', 'variant') },
          'libraries' => libraries,
          'produced' => produced_summary(produced),
          'token_stats' => token_stats(produced),
          'verified' => verified_summary(input.fetch('cases'), verified),
          'cross' => cross_summary(verify.fetch('tokens'), verified),
          'jwks' => jwks_summary(jwks),
          'keys' => keys_summary(jwks, loaded),
          'github_token' => github_summary(github, loaded)
        }
      end

      def duplicate_handling(outcomes, cases_by_variant, part)
        variants = DUPLICATES.fetch(part)
        last_wrong = combined_status(outcomes, cases_by_variant[variants['last_wrong']])
        first_wrong = combined_status(outcomes, cases_by_variant[variants['first_wrong']])
        return 'unsupported' unless last_wrong && first_wrong
        return 'unchecked' if variants['control'] && combined_status(outcomes, cases_by_variant[variants['control']]) == 'accepted'

        { %w[rejected accepted] => 'last', %w[rejected rejected] => 'rejects',
          %w[accepted rejected] => 'first' }.fetch([last_wrong, first_wrong], 'both')
      end

      def nested_handling(outcomes, cases_by_variant)
        nested, bad_inner, inner_none = %w[nested nested_bad_inner nested_inner_none].map do |variant|
          combined_status(outcomes, cases_by_variant[variant])
        end
        return 'unsupported' unless nested && bad_inner && inner_none
        return 'opaque' if combined_status(outcomes, cases_by_variant['opaque_payload']) == 'accepted'
        return 'rejects' if [nested, bad_inner, inner_none].all?('rejected')
        return 'skips_signature' if bad_inner == 'accepted'
        return 'unsigned_inner' if inner_none == 'accepted'

        'verifies'
      end

      def combined_status(outcomes, cases)
        statuses = Array(cases).map { |item| outcomes.dig(item['id'], 'status') || 'missing' }
        return nil if statuses.empty? || statuses.any? { |status| %w[missing unsupported].include?(status) }

        statuses.all?('accepted') ? 'accepted' : 'rejected'
      end

      def why(variant)
        rfc, text = WHY[variant]
        return {} unless rfc

        label, url = RFC.fetch(rfc)
        { 'why' => text, 'reference' => { 'label' => label, 'url' => url } }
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

      ENCRYPTION_ALGORITHMS = /\A(RSA-OAEP|RSA1_5|ECDH-ES|A\d+(KW|GCMKW)|dir)/

      def key_role(key)
        return 'encryption' if key['use'] == 'enc' || key['alg'].to_s.match?(ENCRYPTION_ALGORITHMS) || key['type'].to_s.match?(/X(25519|448)/)
        return 'short' if (bits = key['type'].to_s[/\ARSA (\d+)\z/, 1]) && bits.to_i < 2048

        'signing'
      end

      def loaded_status(result)
        return 'missing' if result.nil?
        return 'unsupported' if result['unsupported']

        result['ok'] ? 'loaded' : 'failed'
      end

      def keys_summary(jwks, loaded)
        return nil if loaded.empty?

        providers = (jwks || { 'providers' => [] }).fetch('providers').reject { |provider| provider['error'] }
        libraries = loaded.flat_map do |result|
          result.fetch('libraries').map do |library|
            id = library_id(result, library)
            next [id, { 'status' => 'unsupported' }] if library['jwks_unsupported'] || library['jwks'].nil?

            sets = providers.to_h do |provider|
              set = library['jwks'][provider['provider']]
              keys = Array(set&.fetch('keys', nil))
              failed = keys.each_with_index.reject { |key, _| key['ok'] }.map do |key, index|
                { 'index' => index, 'error' => key['error'].to_s[0, 200] }
              end
              summary = { 'status' => loaded_status(set), 'loaded' => keys.size - failed.size, 'keys' => keys.size, 'failed' => failed }
              summary['error'] = set['error'].to_s[0, 200] if summary['status'] == 'failed'
              [provider['provider'], summary]
            end
            [id, { 'status' => 'supported', 'sets' => sets }]
          end
        end.to_h
        {
          'providers' => providers.to_h do |provider|
            keys = provider.fetch('key_details', []).map { |key| key.slice('kid', 'type', 'alg', 'use').merge('role' => key_role(key)) }
            [provider['provider'], keys]
          end,
          'libraries' => libraries
        }
      end

      def github_summary(github, loaded)
        return nil if github.nil? && loaded.empty?

        token = github.nil? || github['error'] ? { 'error' => github&.fetch('error', nil) || 'No token' } : github.slice('issuer', 'audience', 'alg', 'kid', 'lifetime')
        libraries = loaded.flat_map do |result|
          result.fetch('libraries').map do |library|
            outcome = library['github']
            entry = { 'status' => outcome.nil? ? 'missing' : state(outcome) }
            entry['error'] = outcome['error'].to_s[0, 200] if entry['status'] == 'rejected'
            [library_id(result, library), entry]
          end
        end.to_h
        { 'token' => token, 'libraries' => libraries }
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
