# frozen_string_literal: true

require 'json'
require 'net/http'
require 'time'
require 'uri'
require_relative 'libraries'

module Interop
  # Looks up when each installed library version was published
  module Releases
    class << self
      def dates(libraries)
        libraries.map do |library|
          Thread.new { [library['id'], date(library['id'], library['version'])] }
        end.to_h(&:value).compact
      end

      def date(id, version)
        source = LIBRARIES[id] or return nil
        version = version.to_s.split.first.to_s
        time = public_send(source.fetch('registry'), source.fetch('package'), version)
        time && Time.parse(time.to_s).utc.strftime('%Y-%m-%d')
      rescue StandardError
        nil
      end

      def npm(package, version)
        get("https://registry.npmjs.org/#{package}").dig('time', version)
      end

      def pypi(package, version)
        get("https://pypi.org/pypi/#{package}/#{version}/json").fetch('urls').map { |file| file['upload_time_iso_8601'] }.min
      end

      def go(package, version)
        get("https://proxy.golang.org/#{package.downcase}/@v/#{version}.info")['Time']
      end

      def maven(package, version)
        group, artifact = package.split(':')
        uri = URI("https://repo1.maven.org/maven2/#{group.tr('.', '/')}/#{artifact}/#{version}/#{artifact}-#{version}.pom")
        response = Net::HTTP.start(uri.host, uri.port, use_ssl: true, open_timeout: 10, read_timeout: 10) do |http|
          http.head(uri.request_uri, 'User-Agent' => 'jwt-interop')
        end
        response['last-modified']
      end

      def nuget(package, version)
        get("https://api.nuget.org/v3/registration5-semver1/#{package.downcase}/#{version.downcase}.json")['published']
      end

      def packagist(package, version)
        get("https://repo.packagist.org/p2/#{package}.json").dig('packages', package)
          .find { |release| [version, "v#{version}"].include?(release['version']) || release['version'] == version.delete_prefix('v') }
          &.fetch('time')
      end

      def crates(package, version)
        get("https://crates.io/api/v1/crates/#{package}/#{version}").dig('version', 'created_at')
      end

      def github(package, version)
        headers = ENV['GITHUB_TOKEN'] ? { 'Authorization' => "Bearer #{ENV.fetch('GITHUB_TOKEN')}" } : {}
        ["v#{version}", version].each do |tag|
          return get("https://api.github.com/repos/#{package}/releases/tags/#{tag}", headers)['published_at']
        rescue StandardError
          next
        end
        nil
      end

      def hex(package, version)
        get("https://hex.pm/api/packages/#{package}/releases/#{version}")['inserted_at']
      end

      def rubygems(package, version)
        get("https://rubygems.org/api/v1/versions/#{package}.json").find { |release| release['number'] == version }&.fetch('created_at')
      end

      private

      def get(url, headers = {}, redirects = 3)
        uri = URI(url)
        response = Net::HTTP.start(uri.host, uri.port, use_ssl: true, open_timeout: 10, read_timeout: 20) do |http|
          http.get(uri.request_uri, { 'User-Agent' => 'jwt-interop', 'Accept' => 'application/json' }.merge(headers))
        end
        return get(URI.join(url, response['location']).to_s, headers, redirects - 1) if response.is_a?(Net::HTTPRedirection) && redirects.positive?
        raise "HTTP #{response.code} from #{uri.host}" unless response.is_a?(Net::HTTPSuccess)

        JSON.parse(response.body)
      end
    end
  end
end
