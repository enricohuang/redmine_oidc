# frozen_string_literal: true

require File.expand_path('../test_helper', __dir__)

class RedmineOidcClientTest < ActiveSupport::TestCase
  include OidcTestHelper

  def setup
    configure_oidc
  end

  def query_of(url)
    Rack::Utils.parse_query(URI.parse(url).query)
  end

  def test_pkce_code_challenge_matches_rfc7636_example
    assert_equal 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
                 RedmineOidc::OidcClient.code_challenge('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk')
  end

  def test_code_verifier_is_long_enough
    verifier = RedmineOidc::OidcClient.generate_code_verifier
    assert verifier.length.between?(43, 128)
    assert_match(/\A[A-Za-z0-9\-_]+\z/, verifier)
  end

  def test_authorization_url
    stub_provider
    url = RedmineOidc::OidcClient.new.authorization_url(
      redirect_uri: 'https://redmine.example/oidc/callback', state: 'st', nonce: 'nn', code_verifier: 'verifier'
    )
    query = query_of(url)

    assert url.start_with?("#{OidcTestHelper::ISSUER}/authorize?")
    assert_equal 'code', query['response_type']
    assert_equal OidcTestHelper::CLIENT_ID, query['client_id']
    assert_equal 'openid email profile', query['scope']
    assert_equal 'st', query['state']
    assert_equal 'nn', query['nonce']
    assert_equal 'S256', query['code_challenge_method']
    assert_equal RedmineOidc::OidcClient.code_challenge('verifier'), query['code_challenge']
    assert_nil query['acr_values']
  end

  def test_openid_scope_is_always_requested
    configure_oidc('scopes' => 'email, profile')
    stub_provider
    url = RedmineOidc::OidcClient.new.authorization_url(redirect_uri: 'https://r/cb', state: 's', nonce: 'n', code_verifier: 'v')
    assert_equal 'openid email profile', query_of(url)['scope']
  end

  def test_extra_parameters_cannot_override_security_parameters
    configure_oidc('extra_authorize_params' => "prompt=select_account\nstate=evil&code_challenge_method=plain&domain_hint=example.com")
    stub_provider
    url = RedmineOidc::OidcClient.new.authorization_url(redirect_uri: 'https://r/cb', state: 's', nonce: 'n', code_verifier: 'v')
    query = query_of(url)

    assert_equal 'select_account', query['prompt']
    assert_equal 'example.com', query['domain_hint']
    assert_equal 's', query['state']
    assert_equal 'S256', query['code_challenge_method']
  end

  def test_acr_values_are_requested_as_essential_claim
    configure_oidc('acr_values' => 'urn:mfa')
    stub_provider
    url = RedmineOidc::OidcClient.new.authorization_url(redirect_uri: 'https://r/cb', state: 's', nonce: 'n', code_verifier: 'v')
    query = query_of(url)

    assert_equal 'urn:mfa', query['acr_values']
    assert_equal({'id_token' => {'acr' => {'essential' => true, 'values' => ['urn:mfa']}}}, JSON.parse(query['claims']))
  end

  def test_discovery_rejects_issuer_mismatch
    client = RedmineOidc::OidcClient.new
    client.stubs(:request_json).returns(discovery_document('issuer' => 'https://evil.example'))
    error = assert_raises(RedmineOidc::ProviderError) { client.discovery }
    assert_match(/issuer mismatch/, error.message)
  end

  def test_discovery_accepts_trailing_slash_difference
    configure_oidc('issuer_url' => "#{OidcTestHelper::ISSUER}/")
    client = RedmineOidc::OidcClient.new
    client.stubs(:request_json).returns(discovery_document('issuer' => "#{OidcTestHelper::ISSUER}/"))
    assert_equal "#{OidcTestHelper::ISSUER}/", client.issuer
  end

  def test_discovery_rejects_plain_http_endpoints
    client = RedmineOidc::OidcClient.new
    client.stubs(:request_json).returns(discovery_document('token_endpoint' => 'http://issuer.example/token'))
    error = assert_raises(RedmineOidc::ProviderError) { client.discovery }
    assert_match(/https/, error.message)
  end

  def test_plain_http_issuer_is_rejected
    configure_oidc('issuer_url' => 'http://issuer.example')
    error = assert_raises(RedmineOidc::ProviderError) { RedmineOidc::OidcClient.new.discovery }
    assert_match(/https/, error.message)
  end

  def test_token_request_uses_client_secret_post_when_supported
    stub_provider
    client = RedmineOidc::OidcClient.new
    client.expects(:request_json).with do |uri, klass, form:, headers:|
      uri.to_s == "#{OidcTestHelper::ISSUER}/token" && klass == Net::HTTP::Post &&
        form['client_secret'] == OidcTestHelper::CLIENT_SECRET && form['code_verifier'] == 'verifier' &&
        form['grant_type'] == 'authorization_code' && headers.empty?
    end.returns('id_token' => 'x')

    client.exchange_code('code', redirect_uri: 'https://r/cb', code_verifier: 'verifier')
  end

  def test_token_request_uses_basic_authentication_otherwise
    stub_provider(discovery: discovery_document('token_endpoint_auth_methods_supported' => ['client_secret_basic']))
    client = RedmineOidc::OidcClient.new
    expected = "Basic #{["#{OidcTestHelper::CLIENT_ID}:#{OidcTestHelper::CLIENT_SECRET}"].pack('m0')}"
    client.expects(:request_json).with do |_uri, _klass, form:, headers:|
      form['client_secret'].nil? && headers['Authorization'] == expected
    end.returns('id_token' => 'x')

    client.exchange_code('code', redirect_uri: 'https://r/cb', code_verifier: 'verifier')
  end

  def test_end_session_url
    stub_provider
    url = RedmineOidc::OidcClient.new.end_session_url(post_logout_redirect_uri: 'https://redmine.example/', id_token_hint: 'tok')
    query = query_of(url)
    assert url.start_with?("#{OidcTestHelper::ISSUER}/logout?")
    assert_equal 'tok', query['id_token_hint']
    assert_equal OidcTestHelper::CLIENT_ID, query['client_id']
    assert_equal 'https://redmine.example/', query['post_logout_redirect_uri']
  end

  def test_end_session_url_is_nil_without_endpoint
    stub_provider(discovery: discovery_document.except('end_session_endpoint'))
    assert_nil RedmineOidc::OidcClient.new.end_session_url(post_logout_redirect_uri: 'https://redmine.example/')
  end
end
