# frozen_string_literal: true

require File.expand_path('../test_helper', __dir__)

class RedmineOidcAccountLinkTest < Redmine::IntegrationTest
  include OidcTestHelper

  def setup
    super
    configure_oidc
    stub_provider
    OidcUserLink.delete_all
  end

  def start_link
    post '/oidc/link'
    assert_response :redirect
    authorize_query
  end

  def complete_link(sub)
    query = start_link
    stub_token_response(id_token: sign_id_token(id_token_claims('sub' => sub, 'nonce' => query['nonce'])))
    get '/oidc/callback', params: {code: 'auth-code', state: query['state']}
  end

  def test_link_requires_login
    post '/oidc/link'
    assert_response :redirect
    assert_match %r{/login\?back_url=}, response.location
    assert_nil session[:oidc_flow]
  end

  def test_link_is_not_reachable_with_get
    log_user('jsmith', 'jsmith')
    get '/oidc/link'
    assert_response :not_found
  end

  def test_link_with_any_email
    log_user('jsmith', 'jsmith')
    complete_link('jsmith-at-idp')

    assert_redirected_to '/my/account'
    assert_equal I18n.t(:oidc_notice_linked), flash[:notice]
    assert_equal ['jsmith-at-idp'], User.find(2).oidc_user_links.pluck(:uid)
  end

  def test_link_already_used_by_another_user_is_refused
    OidcUserLink.create!(user: User.find(3), issuer: OidcTestHelper::ISSUER, uid: 'taken')
    log_user('jsmith', 'jsmith')
    complete_link('taken')

    assert_redirected_to '/my/account'
    assert_equal I18n.t(:oidc_error_uid_taken), flash[:error]
    assert_empty User.find(2).oidc_user_links
  end

  def test_link_flow_bound_to_the_user_that_started_it
    log_user('jsmith', 'jsmith')
    query = start_link
    flow = session[:oidc_flow]
    stub_token_response(id_token: sign_id_token(id_token_claims('sub' => 'x', 'nonce' => query['nonce'])))

    # Another user signs in in the same browser before the callback
    post '/logout'
    log_user('dlopper', 'foo')
    get '/oidc/callback', params: {code: 'auth-code', state: flow['state']}

    assert_equal I18n.t(:oidc_error_invalid_state), flash[:error]
    assert_equal 0, OidcUserLink.count
  end

  def test_link_requires_sudo_mode_when_enabled
    Redmine::SudoMode.stubs(:enabled?).returns(true)
    log_user('jsmith', 'jsmith')
    travel_to(Time.now + 20.minutes) do
      post '/oidc/link'
      assert_response :success
      assert_select 'input[name=sudo_password]'
      assert_nil session[:oidc_flow]

      post '/oidc/link', params: {sudo_password: 'jsmith'}
      assert_response :redirect
      assert session[:oidc_flow].present?
    end
  end

  def test_authorize_when_logged_in_does_not_link
    log_user('jsmith', 'jsmith')
    get '/oidc/authorize'
    assert_redirected_to '/my/page'
    assert_nil session[:oidc_flow]
  end

  def test_my_account_shows_link_button
    log_user('jsmith', 'jsmith')
    get '/my/account'
    assert_select 'a.oidc-link-button[href="/oidc/link"][data-method="post"]'
  end

  def test_unlink_own_link_only
    own = OidcUserLink.create!(user: User.find(2), issuer: OidcTestHelper::ISSUER, uid: 'mine')
    other = OidcUserLink.create!(user: User.find(3), issuer: OidcTestHelper::ISSUER, uid: 'theirs')
    log_user('jsmith', 'jsmith')

    post '/oidc/unlink', params: {id: other.id}
    assert_equal I18n.t(:oidc_warning_not_linked), flash[:warning]
    assert OidcUserLink.exists?(other.id)

    post '/oidc/unlink', params: {id: own.id}
    assert_equal I18n.t(:oidc_notice_unlinked), flash[:notice]
    assert_not OidcUserLink.exists?(own.id)
  end

  def test_admin_unlink_requires_admin
    link = OidcUserLink.create!(user: User.find(3), issuer: OidcTestHelper::ISSUER, uid: 'theirs')

    log_user('jsmith', 'jsmith')
    post "/oidc/admin_unlink/#{link.id}"
    assert_response :forbidden
    assert OidcUserLink.exists?(link.id)

    post '/logout'
    log_user('admin', 'admin')
    post "/oidc/admin_unlink/#{link.id}"
    assert_redirected_to '/users/3/edit'
    assert_not OidcUserLink.exists?(link.id)
  end
end
