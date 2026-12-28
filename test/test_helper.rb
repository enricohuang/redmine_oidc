# frozen_string_literal: true

# Redmine's test helper
require File.expand_path('test/test_helper', Dir.pwd)
require 'jwt'

# Builds a fake OpenID Connect provider: discovery document, JWKS and signed
# ID tokens. Network calls are replaced by mocha stubs.
module OidcTestHelper
  ISSUER        = 'https://issuer.example'
  CLIENT_ID     = 'redmine-oidc'
  CLIENT_SECRET = 'redmine-secret'
  KID           = 'test-key-1'

  def self.signing_key
    @signing_key ||= OpenSSL::PKey::RSA.generate(2048)
  end

  def self.other_key
    @other_key ||= OpenSSL::PKey::RSA.generate(2048)
  end

  def oidc_settings(overrides = {})
    RedmineOidc::Configuration::DEFAULTS.merge(
      'issuer_url'        => ISSUER,
      'client_identifier' => CLIENT_ID,
      'client_secret'     => CLIENT_SECRET,
      'button_label'      => 'Sign in with OIDC'
    ).merge(overrides)
  end

  def configure_oidc(overrides = {})
    Setting.plugin_redmine_oidc = oidc_settings(overrides)
  end

  def discovery_document(overrides = {})
    {
      'issuer'                                => ISSUER,
      'authorization_endpoint'                => "#{ISSUER}/authorize",
      'token_endpoint'                        => "#{ISSUER}/token",
      'userinfo_endpoint'                     => "#{ISSUER}/userinfo",
      'jwks_uri'                              => "#{ISSUER}/jwks",
      'end_session_endpoint'                  => "#{ISSUER}/logout",
      'id_token_signing_alg_values_supported' => ['RS256'],
      'token_endpoint_auth_methods_supported' => %w[client_secret_basic client_secret_post]
    }.merge(overrides)
  end

  def jwks_document(key = OidcTestHelper.signing_key, kid = KID)
    jwk = JWT::JWK.new(key, {kid: kid}).export
    {'keys' => [jwk.transform_keys(&:to_s).merge('use' => 'sig', 'alg' => 'RS256')]}
  end

  def id_token_claims(overrides = {})
    now = Time.now.to_i
    {
      'iss'   => ISSUER,
      'sub'   => 'oidc-subject',
      'aud'   => CLIENT_ID,
      'exp'   => now + 300,
      'iat'   => now,
      'nonce' => 'expected-nonce'
    }.merge(overrides)
  end

  def sign_id_token(claims, key: OidcTestHelper.signing_key, kid: KID, alg: 'RS256')
    JWT.encode(claims, key, alg, {'kid' => kid})
  end

  def stub_provider(discovery: discovery_document, jwks: jwks_document)
    RedmineOidc::OidcClient.any_instance.stubs(:discovery).returns(discovery)
    RedmineOidc::OidcClient.any_instance.stubs(:jwks).returns(jwks)
  end

  def stub_token_response(id_token:, access_token: 'access-token', userinfo: nil)
    RedmineOidc::OidcClient.any_instance.stubs(:exchange_code).returns('id_token' => id_token, 'access_token' => access_token)
    RedmineOidc::OidcClient.any_instance.stubs(:userinfo).returns(userinfo)
  end

  # --- integration test helpers -------------------------------------------

  # Starts the flow and returns the state and nonce sent to the provider.
  def begin_oidc_login(params = {})
    get '/oidc/authorize', params: params
    assert_response :redirect
    authorize_query
  end

  def authorize_query
    location = URI.parse(response.location)
    assert_equal "#{ISSUER}/authorize", "#{location.scheme}://#{location.host}#{location.path}"
    Rack::Utils.parse_query(location.query)
  end

  # Signs in through the whole flow. claims are merged into the ID token.
  def oidc_login(claims: {}, userinfo: nil, start_params: {})
    query = begin_oidc_login(start_params)
    token = sign_id_token(id_token_claims({'nonce' => query['nonce']}.merge(claims)))
    stub_token_response(id_token: token, userinfo: userinfo)
    get '/oidc/callback', params: {code: 'auth-code', state: query['state']}
  end

  def enable_totp(user)
    user.update!(twofa_scheme: 'totp', twofa_totp_key: ROTP::Base32.random)
    user
  end
end
