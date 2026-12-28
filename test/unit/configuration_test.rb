# frozen_string_literal: true

require File.expand_path('../test_helper', __dir__)

class RedmineOidcConfigurationTest < ActiveSupport::TestCase
  include OidcTestHelper

  def teardown
    RedmineOidc::Configuration::EXTERNAL_KEYS.each_value { |name| ENV.delete(name) }
  end

  def test_defaults_fill_missing_settings
    Setting.plugin_redmine_oidc = {'issuer_url' => 'https://x.example'}
    settings = RedmineOidc::Configuration.settings
    assert_equal 'https://x.example', settings['issuer_url']
    assert_equal '1', settings['require_email_verified']
    assert_equal 'enforce', settings['twofa_mode']
  end

  def test_environment_overrides_database
    configure_oidc
    ENV['REDMINE_OIDC_CLIENT_SECRET'] = 'from-env'
    assert_equal 'from-env', RedmineOidc::Configuration['client_secret']
    assert_equal :env, RedmineOidc::Configuration.external_source('client_secret')
    assert_nil RedmineOidc::Configuration.external_source('client_identifier')
  end

  def test_issuer_url_is_normalized
    configure_oidc('issuer_url' => ' https://issuer.example/ ')
    assert_equal 'https://issuer.example', RedmineOidc::Configuration.issuer_url
  end

  def test_configured
    configure_oidc
    assert RedmineOidc::Configuration.configured?
    configure_oidc('client_secret' => '')
    assert_not RedmineOidc::Configuration.configured?
  end
end
