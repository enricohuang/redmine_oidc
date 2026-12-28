# frozen_string_literal: true

require File.expand_path('../test_helper', __dir__)

class RedmineOidcLoginFlowTest < Redmine::IntegrationTest
  include OidcTestHelper

  def setup
    super
    configure_oidc
    stub_provider
    OidcUserLink.delete_all
    @user = User.find(2) # jsmith
  end

  def verified_email_claims(user = @user)
    {'email' => user.mail, 'email_verified' => true}
  end

  def assert_logged_in_as(user)
    assert_equal user.id, session[:user_id]
  end

  def assert_not_logged_in
    assert_nil session[:user_id]
  end

  # --- authorization request ----------------------------------------------

  def test_authorize_redirects_to_provider_with_state_nonce_and_pkce
    query = begin_oidc_login(back_url: '/issues')

    flow = session[:oidc_flow]
    assert_equal flow['state'], query['state']
    assert_equal flow['nonce'], query['nonce']
    assert_equal RedmineOidc::OidcClient.code_challenge(flow['code_verifier']), query['code_challenge']
    assert_equal 'S256', query['code_challenge_method']
    assert_equal 'http://localhost:3000/oidc/callback', query['redirect_uri']
    assert_equal '/issues', flow['back_url']
  end

  def test_authorize_drops_external_back_url
    begin_oidc_login(back_url: 'https://evil.example/phish')
    assert_nil session[:oidc_flow]['back_url']
  end

  def test_authorize_when_not_configured
    configure_oidc('client_secret' => '')
    get '/oidc/authorize'
    assert_redirected_to '/login'
    assert_equal I18n.t(:oidc_error_not_configured), flash[:error]
  end

  def test_authorize_when_provider_is_unreachable
    RedmineOidc::OidcClient.any_instance.stubs(:discovery).raises(RedmineOidc::ProviderError, 'down')
    get '/oidc/authorize'
    assert_redirected_to '/login'
    assert_equal I18n.t(:oidc_error_provider_unreachable), flash[:error]
    assert_nil session[:oidc_flow]
  end

  # --- successful login ----------------------------------------------------

  def test_login_by_verified_email_creates_link
    @user.update_column(:last_login_on, nil)
    oidc_login(claims: verified_email_claims, start_params: {back_url: '/issues'})

    assert_redirected_to '/issues'
    assert_logged_in_as @user
    assert session[:oidc_login]
    assert session[:oidc_id_token].present?
    assert_not_nil session[:sudo_timestamp]
    assert_not_nil @user.reload.last_login_on
    assert_nil session[:oidc_flow]

    link = OidcUserLink.find_by!(user_id: @user.id)
    assert_equal OidcTestHelper::ISSUER, link.issuer
    assert_equal 'oidc-subject', link.uid
  end

  def test_login_by_existing_link_ignores_email
    OidcUserLink.create!(user: @user, issuer: OidcTestHelper::ISSUER, uid: 'oidc-subject')
    oidc_login(claims: {'email' => 'someone-else@example.net'})

    assert_redirected_to '/my/page'
    assert_logged_in_as @user
  end

  def test_session_is_renewed_on_login
    begin_oidc_login
    old_session_id = session.id
    get '/oidc/callback', params: {code: 'x', state: 'wrong'}
    oidc_login(claims: verified_email_claims)
    assert_not_equal old_session_id, session.id
  end

  def test_email_from_userinfo_is_used_when_subjects_match
    oidc_login(userinfo: {'sub' => 'oidc-subject', 'email' => @user.mail, 'email_verified' => true})
    assert_logged_in_as @user
  end

  # --- rejected logins -----------------------------------------------------

  def test_invalid_state_is_rejected
    begin_oidc_login
    get '/oidc/callback', params: {code: 'auth-code', state: 'forged'}

    assert_redirected_to '/login'
    assert_equal I18n.t(:oidc_error_invalid_state), flash[:error]
    assert_not_logged_in
  end

  def test_callback_without_flow_is_rejected
    get '/oidc/callback', params: {code: 'auth-code', state: 'anything'}
    assert_redirected_to '/login'
    assert_equal I18n.t(:oidc_error_invalid_state), flash[:error]
  end

  def test_state_cannot_be_replayed
    query = begin_oidc_login
    token = sign_id_token(id_token_claims(verified_email_claims.merge('nonce' => query['nonce'])))
    stub_token_response(id_token: token)
    get '/oidc/callback', params: {code: 'auth-code', state: query['state']}
    assert_logged_in_as @user

    reset!
    get '/oidc/callback', params: {code: 'auth-code', state: query['state']}
    assert_equal I18n.t(:oidc_error_invalid_state), flash[:error]
    assert_not_logged_in
  end

  def test_expired_flow_is_rejected
    query = begin_oidc_login
    travel_to(Time.now + 11.minutes) do
      get '/oidc/callback', params: {code: 'auth-code', state: query['state']}
    end
    assert_equal I18n.t(:oidc_error_invalid_state), flash[:error]
  end

  def test_token_with_wrong_nonce_is_rejected
    oidc_login(claims: verified_email_claims.merge('nonce' => 'replayed-nonce'))

    assert_redirected_to '/login'
    assert_equal I18n.t(:oidc_error_callback_failed), flash[:error]
    assert_not_logged_in
    assert_equal 0, OidcUserLink.count
  end

  def test_token_signed_by_unknown_key_is_rejected
    query = begin_oidc_login
    token = sign_id_token(id_token_claims(verified_email_claims.merge('nonce' => query['nonce'])), key: OidcTestHelper.other_key)
    stub_token_response(id_token: token)
    get '/oidc/callback', params: {code: 'auth-code', state: query['state']}

    assert_equal I18n.t(:oidc_error_callback_failed), flash[:error]
    assert_not_logged_in
  end

  def test_userinfo_for_another_subject_is_rejected
    oidc_login(claims: verified_email_claims, userinfo: {'sub' => 'someone-else', 'email' => User.find(1).mail})

    assert_equal I18n.t(:oidc_error_callback_failed), flash[:error]
    assert_not_logged_in
  end

  def test_provider_error_is_reported_without_description
    query = begin_oidc_login
    get '/oidc/callback', params: {state: query['state'], error: 'access_denied<script>', error_description: 'Click http://evil.example'}

    assert_equal I18n.t(:oidc_error_provider_denied, message: 'access_deniedscript'), flash[:error]
    assert_not_logged_in
  end

  def test_unverified_email_is_not_matched
    oidc_login(claims: {'email' => @user.mail, 'email_verified' => false})

    assert_equal I18n.t(:oidc_error_no_matching_user), flash[:error]
    assert_not_logged_in
    assert_equal 0, OidcUserLink.count
  end

  def test_email_without_verified_claim_can_be_trusted_when_configured
    configure_oidc('require_email_verified' => '0')
    oidc_login(claims: {'email' => @user.mail})
    assert_logged_in_as @user
  end

  def test_email_matching_can_be_disabled
    configure_oidc('email_matching' => '0')
    oidc_login(claims: verified_email_claims)
    assert_equal I18n.t(:oidc_error_no_matching_user), flash[:error]
  end

  def test_email_match_is_ignored_when_account_is_linked_to_another_identity
    OidcUserLink.create!(user: @user, issuer: OidcTestHelper::ISSUER, uid: 'original-subject')
    oidc_login(claims: verified_email_claims.merge('sub' => 'new-subject'))

    assert_equal I18n.t(:oidc_error_no_matching_user), flash[:error]
    assert_not_logged_in
    assert_equal ['original-subject'], @user.oidc_user_links.pluck(:uid)
  end

  def test_locked_user_is_rejected_and_not_linked
    @user.lock!
    oidc_login(claims: verified_email_claims)

    assert_equal I18n.t(:oidc_error_user_inactive), flash[:error]
    assert_not_logged_in
    assert_equal 0, OidcUserLink.count
  end

  def test_failure_keeps_local_login_available_with_auto_login
    configure_oidc('oidc_auto_login' => '1')
    begin_oidc_login(back_url: '/issues')
    get '/oidc/callback', params: {code: 'auth-code', state: 'forged'}
    assert_redirected_to '/login?back_url=%2Fissues&local_login=1'
  end

  # --- auto-registration ---------------------------------------------------

  def test_auto_registration_creates_active_account
    configure_oidc('auto_registration' => '1')
    claims = {'sub' => 'new-person', 'email' => 'new.person@example.net', 'email_verified' => true,
              'given_name' => 'New', 'family_name' => 'Person'}

    assert_difference 'User.count', 1 do
      oidc_login(claims: claims)
    end
    user = User.find_by_mail('new.person@example.net')
    assert user.active?
    assert_equal 'new.person', user.login
    assert_equal %w[New Person], [user.firstname, user.lastname]
    assert_logged_in_as user
    assert_equal 'new-person', user.oidc_user_links.first.uid
  end

  def test_auto_registration_can_require_administrator_approval
    configure_oidc('auto_registration' => '1', 'auto_registration_activate' => '0')
    ActionMailer::Base.deliveries.clear

    oidc_login(claims: {'sub' => 'new-person', 'email' => 'new.person@example.net', 'email_verified' => true})

    user = User.find_by_mail('new.person@example.net')
    assert user.registered?
    assert_not_logged_in
    assert_equal I18n.t(:oidc_notice_account_pending), flash[:notice]
    assert_not_empty ActionMailer::Base.deliveries
  end

  def test_auto_registration_requires_verified_email
    configure_oidc('auto_registration' => '1')
    assert_no_difference 'User.count' do
      oidc_login(claims: {'sub' => 'new-person', 'email' => 'new.person@example.net'})
    end
    assert_equal I18n.t(:oidc_error_no_matching_user), flash[:error]
  end

  # --- two-factor authentication ------------------------------------------

  def test_redmine_twofa_is_required_by_default
    with_settings twofa: '1' do
      enable_totp(@user)
      oidc_login(claims: verified_email_claims)

      assert_redirected_to '/account/twofa/confirm'
      assert_not_logged_in

      post '/account/twofa', params: {twofa_code: ROTP::TOTP.new(@user.reload.twofa_totp_key).now}
      assert_redirected_to '/my/page'
      assert_logged_in_as @user
      assert session[:oidc_login], 'OIDC session data must survive the two-factor step'
      assert session[:oidc_id_token].present?
      assert_nil session[:oidc_pending_login]
    end
  end

  def test_twofa_can_be_delegated_to_provider
    configure_oidc('twofa_mode' => 'bypass')
    with_settings twofa: '1' do
      enable_totp(@user)
      oidc_login(claims: verified_email_claims)
      assert_redirected_to '/my/page'
      assert_logged_in_as @user
    end
  end

  def test_twofa_enrolment_is_not_forced_when_delegated_to_provider
    configure_oidc('twofa_mode' => 'bypass')
    with_settings twofa: '2' do
      oidc_login(claims: verified_email_claims)
      follow_redirect!
      assert_response :success
      assert_equal '/my/page', path
    end
  end

  def test_twofa_enrolment_is_forced_by_default
    with_settings twofa: '2' do
      oidc_login(claims: verified_email_claims)
      follow_redirect!
      assert_redirected_to '/my/twofa/totp/activate/confirm'
    end
  end
end
