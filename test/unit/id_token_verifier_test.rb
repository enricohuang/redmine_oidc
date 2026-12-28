# frozen_string_literal: true

require File.expand_path('../test_helper', __dir__)

class RedmineOidcIdTokenVerifierTest < ActiveSupport::TestCase
  include OidcTestHelper

  def setup
    configure_oidc
    stub_provider
    @client = RedmineOidc::OidcClient.new
  end

  def verify(token, nonce: 'expected-nonce')
    @client.verify_id_token(token, nonce: nonce)
  end

  def assert_rejected(token, message = nil, nonce: 'expected-nonce')
    error = assert_raises(RedmineOidc::ValidationError) { verify(token, nonce: nonce) }
    assert_match message, error.message if message
  end

  def test_valid_token_returns_claims
    claims = verify(sign_id_token(id_token_claims('email' => 'jsmith@somenet.foo')))
    assert_equal 'oidc-subject', claims['sub']
    assert_equal 'jsmith@somenet.foo', claims['email']
  end

  def test_token_signed_by_another_key_is_rejected
    assert_rejected sign_id_token(id_token_claims, key: OidcTestHelper.other_key), /Signature/
  end

  def test_unsigned_token_is_rejected
    token = JWT.encode(id_token_claims, nil, 'none')
    assert_rejected token
  end

  def test_hmac_token_signed_with_the_client_secret_is_rejected
    token = JWT.encode(id_token_claims, OidcTestHelper::CLIENT_SECRET * 3, 'HS256', {'kid' => OidcTestHelper::KID})
    assert_rejected token, /algorithm/i
  end

  def test_wrong_issuer_is_rejected
    assert_rejected sign_id_token(id_token_claims('iss' => 'https://evil.example')), /Issuer/i
  end

  def test_wrong_audience_is_rejected
    assert_rejected sign_id_token(id_token_claims('aud' => 'another-client')), /Audience/i
  end

  def test_expired_token_is_rejected
    claims = id_token_claims('exp' => Time.now.to_i - 3600, 'iat' => Time.now.to_i - 7200)
    assert_rejected sign_id_token(claims), /Expired/i
  end

  def test_token_issued_in_the_future_is_rejected
    claims = id_token_claims('iat' => Time.now.to_i + 3600, 'exp' => Time.now.to_i + 7200)
    assert_rejected sign_id_token(claims), /iat/i
  end

  def test_missing_required_claim_is_rejected
    claims = id_token_claims.except('sub')
    assert_rejected sign_id_token(claims), /sub/
  end

  def test_nonce_mismatch_is_rejected
    assert_rejected sign_id_token(id_token_claims('nonce' => 'other')), /nonce/
  end

  def test_missing_nonce_is_rejected
    assert_rejected sign_id_token(id_token_claims.except('nonce')), /nonce/
  end

  def test_blank_expected_nonce_is_rejected
    assert_rejected sign_id_token(id_token_claims), /nonce/, nonce: nil
  end

  def test_several_audiences_require_azp
    claims = id_token_claims('aud' => [OidcTestHelper::CLIENT_ID, 'other'])
    assert_rejected sign_id_token(claims), /azp/

    claims['azp'] = OidcTestHelper::CLIENT_ID
    assert_equal 'oidc-subject', verify(sign_id_token(claims))['sub']
  end

  def test_azp_must_be_the_client
    assert_rejected sign_id_token(id_token_claims('azp' => 'other')), /azp/
  end

  def test_required_acr
    configure_oidc('acr_values' => 'urn:mfa urn:hardware')
    client = RedmineOidc::OidcClient.new

    error = assert_raises(RedmineOidc::ValidationError) do
      client.verify_id_token(sign_id_token(id_token_claims('acr' => 'urn:password')), nonce: 'expected-nonce')
    end
    assert_match(/acr/, error.message)

    claims = client.verify_id_token(sign_id_token(id_token_claims('acr' => 'urn:hardware')), nonce: 'expected-nonce')
    assert_equal 'urn:hardware', claims['acr']
  end

  def test_unknown_kid_reloads_the_jwks
    rotated = jwks_document(OidcTestHelper.other_key, 'rotated-key')
    RedmineOidc::OidcClient.any_instance.unstub(:jwks)
    RedmineOidc::OidcClient.any_instance.stubs(:jwks).with(force_refresh: false).returns(jwks_document)
    RedmineOidc::OidcClient.any_instance.expects(:jwks).with(force_refresh: true).returns(rotated)

    token = sign_id_token(id_token_claims, key: OidcTestHelper.other_key, kid: 'rotated-key')
    assert_equal 'oidc-subject', verify(token)['sub']
  end

  def test_blank_token_is_rejected
    assert_rejected '', /no ID token/
  end
end
