# frozen_string_literal: true

module Interop
  # Where each library's source lives, and where its releases are published
  LIBRARIES = {
    'c/libjwt' => { 'url' => 'https://github.com/benmcollins/libjwt', 'registry' => 'github', 'package' => 'benmcollins/libjwt' },
    'elixir/jose' => { 'url' => 'https://github.com/potatosalad/erlang-jose', 'registry' => 'hex', 'package' => 'jose' },
    'elixir/joken' => { 'url' => 'https://github.com/joken-elixir/joken', 'registry' => 'hex', 'package' => 'joken' },
    'lua/lua-resty-jwt' => { 'url' => 'https://github.com/cdbattags/lua-resty-jwt', 'registry' => 'github', 'package' => 'cdbattags/lua-resty-jwt' },
    'cpp/jwt-cpp' => { 'url' => 'https://github.com/Thalhammer/jwt-cpp', 'registry' => 'github', 'package' => 'Thalhammer/jwt-cpp' },
    'dotnet/Microsoft.IdentityModel.JsonWebTokens' => {
      'url' => 'https://github.com/AzureAD/azure-activedirectory-identitymodel-extensions-for-dotnet',
      'registry' => 'nuget', 'package' => 'Microsoft.IdentityModel.JsonWebTokens'
    },
    'dotnet/System.IdentityModel.Tokens.Jwt' => {
      'url' => 'https://github.com/AzureAD/azure-activedirectory-identitymodel-extensions-for-dotnet',
      'registry' => 'nuget', 'package' => 'System.IdentityModel.Tokens.Jwt'
    },
    'dotnet/JWT' => { 'url' => 'https://github.com/jwt-dotnet/jwt', 'registry' => 'nuget', 'package' => 'JWT' },
    'dotnet/jose-jwt' => { 'url' => 'https://github.com/dvsekhvalnov/jose-jwt', 'registry' => 'nuget', 'package' => 'jose-jwt' },
    'go/go-jose' => { 'url' => 'https://github.com/go-jose/go-jose', 'registry' => 'go', 'package' => 'github.com/go-jose/go-jose/v4' },
    'go/golang-jwt' => { 'url' => 'https://github.com/golang-jwt/jwt', 'registry' => 'go', 'package' => 'github.com/golang-jwt/jwt/v5' },
    'go/jwx' => { 'url' => 'https://github.com/lestrrat-go/jwx', 'registry' => 'go', 'package' => 'github.com/lestrrat-go/jwx/v4' },
    'java/java-jwt' => { 'url' => 'https://github.com/auth0/java-jwt', 'registry' => 'maven', 'package' => 'com.auth0:java-jwt' },
    'java/jjwt' => { 'url' => 'https://github.com/jwtk/jjwt', 'registry' => 'maven', 'package' => 'io.jsonwebtoken:jjwt-api' },
    'java/fusionauth-jwt' => {
      'url' => 'https://github.com/FusionAuth/fusionauth-jwt', 'registry' => 'maven', 'package' => 'io.fusionauth:fusionauth-jwt'
    },
    'java/jose4j' => { 'url' => 'https://bitbucket.org/b_c/jose4j', 'registry' => 'maven', 'package' => 'org.bitbucket.b_c:jose4j' },
    'java/nimbus-jose-jwt' => {
      'url' => 'https://bitbucket.org/connect2id/nimbus-jose-jwt', 'registry' => 'maven', 'package' => 'com.nimbusds:nimbus-jose-jwt'
    },
    'node/fast-jwt' => { 'url' => 'https://github.com/nearform/fast-jwt', 'registry' => 'npm', 'package' => 'fast-jwt' },
    'node/jose' => { 'url' => 'https://github.com/panva/jose', 'registry' => 'npm', 'package' => 'jose' },
    'node/jsrsasign' => { 'url' => 'https://github.com/kjur/jsrsasign', 'registry' => 'npm', 'package' => 'jsrsasign' },
    'node/jsonwebtoken' => { 'url' => 'https://github.com/auth0/node-jsonwebtoken', 'registry' => 'npm', 'package' => 'jsonwebtoken' },
    'php/firebase/php-jwt' => { 'url' => 'https://github.com/firebase/php-jwt', 'registry' => 'packagist', 'package' => 'firebase/php-jwt' },
    'php/lcobucci/jwt' => { 'url' => 'https://github.com/lcobucci/jwt', 'registry' => 'packagist', 'package' => 'lcobucci/jwt' },
    'php/web-token/jwt-library' => {
      'url' => 'https://github.com/web-token/jwt-library', 'registry' => 'packagist', 'package' => 'web-token/jwt-library'
    },
    'python/PyJWT' => { 'url' => 'https://github.com/jpadilla/pyjwt', 'registry' => 'pypi', 'package' => 'PyJWT' },
    'python/joserfc' => { 'url' => 'https://github.com/authlib/joserfc', 'registry' => 'pypi', 'package' => 'joserfc' },
    'python/jwcrypto' => { 'url' => 'https://github.com/latchset/jwcrypto', 'registry' => 'pypi', 'package' => 'jwcrypto' },
    'python/python-jose' => { 'url' => 'https://github.com/mpdavis/python-jose', 'registry' => 'pypi', 'package' => 'python-jose' },
    'ruby/json-jwt' => { 'url' => 'https://github.com/nov/json-jwt', 'registry' => 'rubygems', 'package' => 'json-jwt' },
    'ruby/jwt-pq' => { 'url' => 'https://github.com/marcelopazzo/jwt-pq', 'registry' => 'rubygems', 'package' => 'jwt-pq' },
    'ruby/pq_crypto-jwt' => {
      'url' => 'https://github.com/roman-haidarov/pq_crypto-jwt', 'registry' => 'rubygems', 'package' => 'pq_crypto-jwt'
    },
    'ruby/jwt' => { 'url' => 'https://github.com/jwt/ruby-jwt', 'registry' => 'rubygems', 'package' => 'jwt' },
    'rust/josekit' => { 'url' => 'https://github.com/hidekatsu-izuno/josekit-rs', 'registry' => 'crates', 'package' => 'josekit' },
    'rust/jsonwebtoken' => { 'url' => 'https://github.com/Keats/jsonwebtoken', 'registry' => 'crates', 'package' => 'jsonwebtoken' },
    'rust/jwt-simple' => { 'url' => 'https://github.com/jedisct1/rust-jwt-simple', 'registry' => 'crates', 'package' => 'jwt-simple' },
    'swift/jwt-kit' => { 'url' => 'https://github.com/vapor/jwt-kit', 'registry' => 'github', 'package' => 'vapor/jwt-kit' }
  }.freeze

  LIBRARY_URLS = LIBRARIES.transform_values { |library| library['url'] }.freeze
end
