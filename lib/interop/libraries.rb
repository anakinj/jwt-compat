# frozen_string_literal: true

module Interop
  # Where the source of each library lives
  LIBRARY_URLS = {
    'dotnet/Microsoft.IdentityModel.JsonWebTokens' => 'https://github.com/AzureAD/azure-activedirectory-identitymodel-extensions-for-dotnet',
    'dotnet/System.IdentityModel.Tokens.Jwt' => 'https://github.com/AzureAD/azure-activedirectory-identitymodel-extensions-for-dotnet',
    'dotnet/jose-jwt' => 'https://github.com/dvsekhvalnov/jose-jwt',
    'go/go-jose' => 'https://github.com/go-jose/go-jose',
    'go/golang-jwt' => 'https://github.com/golang-jwt/jwt',
    'go/jwx' => 'https://github.com/lestrrat-go/jwx',
    'java/java-jwt' => 'https://github.com/auth0/java-jwt',
    'java/jjwt' => 'https://github.com/jwtk/jjwt',
    'java/nimbus-jose-jwt' => 'https://bitbucket.org/connect2id/nimbus-jose-jwt',
    'node/fast-jwt' => 'https://github.com/nearform/fast-jwt',
    'node/jose' => 'https://github.com/panva/jose',
    'node/jsonwebtoken' => 'https://github.com/auth0/node-jsonwebtoken',
    'php/firebase/php-jwt' => 'https://github.com/firebase/php-jwt',
    'php/lcobucci/jwt' => 'https://github.com/lcobucci/jwt',
    'php/web-token/jwt-library' => 'https://github.com/web-token/jwt-library',
    'python/PyJWT' => 'https://github.com/jpadilla/pyjwt',
    'python/joserfc' => 'https://github.com/authlib/joserfc',
    'python/jwcrypto' => 'https://github.com/latchset/jwcrypto',
    'python/python-jose' => 'https://github.com/mpdavis/python-jose',
    'ruby/json-jwt' => 'https://github.com/nov/json-jwt',
    'ruby/jwt' => 'https://github.com/jwt/ruby-jwt',
    'rust/josekit' => 'https://github.com/hidekatsu-izuno/josekit-rs',
    'rust/jsonwebtoken' => 'https://github.com/Keats/jsonwebtoken'
  }.freeze
end
