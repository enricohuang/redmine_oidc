# frozen_string_literal: true

require File.expand_path('../test_helper', __dir__)

class RedmineOidcLogoutTest < Redmine::IntegrationTest
  include OidcTestHelper

  def setup
    super
    stub_provider
    OidcUserLink.delete_all
  end

  def sign_in_with_oidc
    oidc_login(claims: {'email' => User.find(2).mail, 'email_verified' => true})
    assert session[:oidc_login]
  end

  def test_rp_initiated_logout
    configure_oidc('rp_initiated_logout' => '1', 'post_logout_redirect_uri' => 'https://redmine.example/bye')
    sign_in_with_oidc
    id_token = session[:oidc_id_token]

    post '/logout'

    assert_response :redirect
    location = URI.parse(response.location)
    query = Rack::Utils.parse_query(location.query)
    assert_equal "#{OidcTestHelper::ISSUER}/logout", "#{location.scheme}://#{location.host}#{location.path}"
    assert_equal id_token, query['id_token_hint']
    assert_equal OidcTestHelper::CLIENT_ID, query['client_id']
    assert_equal 'https://redmine.example/bye', query['post_logout_redirect_uri']
    assert_nil session[:user_id]
  end

  def test_logout_stays_local_by_default
    configure_oidc
    sign_in_with_oidc
    post '/logout'
    assert_redirected_to '/'
    assert_nil session[:user_id]
  end

  def test_logout_stays_local_for_password_logins
    configure_oidc('rp_initiated_logout' => '1')
    log_user('jsmith', 'jsmith')
    post '/logout'
    assert_redirected_to '/'
  end

  def test_logout_stays_local_when_provider_has_no_end_session_endpoint
    configure_oidc('rp_initiated_logout' => '1')
    stub_provider(discovery: discovery_document.except('end_session_endpoint'))
    sign_in_with_oidc
    post '/logout'
    assert_redirected_to '/'
    assert_nil session[:user_id]
  end

  def test_get_logout_still_shows_the_confirmation_form
    configure_oidc('rp_initiated_logout' => '1')
    sign_in_with_oidc
    get '/logout'
    assert_response :success
    assert_equal User.find(2).id, session[:user_id]
  end
end
