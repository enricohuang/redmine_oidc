# frozen_string_literal: true

require File.expand_path('../test_helper', __dir__)

class RedmineOidcAutoLoginTest < Redmine::IntegrationTest
  include OidcTestHelper

  def setup
    super
    configure_oidc('oidc_auto_login' => '1')
  end

  def test_login_page_redirects_to_oidc_when_enabled
    get '/login', params: {back_url: '/my/page'}
    assert_redirected_to '/oidc/authorize?back_url=%2Fmy%2Fpage'
  end

  def test_local_login_param_bypasses_auto_login_redirect
    get '/login', params: {local_login: '1'}

    assert_response :success
    assert_select 'input[name=username]'
  end

  def test_password_login_still_works_when_auto_login_is_enabled
    post '/login', params: {username: 'jsmith', password: 'jsmith'}
    assert_redirected_to '/my/page'
    assert_equal 2, session[:user_id]
  end

  def test_login_page_without_oidc_configuration_does_not_redirect
    configure_oidc('oidc_auto_login' => '1', 'client_identifier' => '', 'client_secret' => '')

    get '/login'

    assert_response :success
    assert_select '.oidc-login-button', 0
  end
end
