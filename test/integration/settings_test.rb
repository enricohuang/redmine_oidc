# frozen_string_literal: true

require File.expand_path('../test_helper', __dir__)

class RedmineOidcSettingsTest < Redmine::IntegrationTest
  include OidcTestHelper

  def setup
    super
    configure_oidc
    log_user('admin', 'admin')
  end

  def test_settings_page_does_not_disclose_the_client_secret
    get '/settings/plugin/redmine_oidc'
    assert_response :success
    assert_select 'input[name=?][type=password]', 'settings[client_secret]'
    assert_not_includes response.body, OidcTestHelper::CLIENT_SECRET
    assert_select 'code', text: 'http://localhost:3000/oidc/callback'
  end

  def test_blank_secret_keeps_the_stored_secret
    post '/settings/plugin/redmine_oidc', params: {settings: oidc_settings('client_secret' => '', 'scopes' => 'openid email')}
    assert_redirected_to '/settings/plugin/redmine_oidc'
    assert_equal OidcTestHelper::CLIENT_SECRET, Setting.plugin_redmine_oidc['client_secret']
    assert_equal 'openid email', Setting.plugin_redmine_oidc['scopes']
  end

  def test_new_secret_replaces_the_stored_secret
    post '/settings/plugin/redmine_oidc', params: {settings: oidc_settings('client_secret' => 'new-secret')}
    assert_equal 'new-secret', Setting.plugin_redmine_oidc['client_secret']
  end

  def test_secret_can_be_cleared
    post '/settings/plugin/redmine_oidc', params: {settings: oidc_settings('client_secret' => '', 'client_secret_clear' => '1')}
    assert_equal '', Setting.plugin_redmine_oidc['client_secret']
    assert_nil Setting.plugin_redmine_oidc['client_secret_clear']
  end

  def test_secret_from_environment_is_reported
    ENV['REDMINE_OIDC_CLIENT_SECRET'] = 'from-env'
    get '/settings/plugin/redmine_oidc'
    assert_select 'input[name=?][disabled]', 'settings[client_secret]'
    assert_includes response.body, 'REDMINE_OIDC_CLIENT_SECRET'
    assert_not_includes response.body, 'from-env'
  ensure
    ENV.delete('REDMINE_OIDC_CLIENT_SECRET')
  end
end
