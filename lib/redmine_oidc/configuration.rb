# frozen_string_literal: true

require 'yaml'

module RedmineOidc
  # Single place to read the plugin settings.
  #
  # The provider connection settings (issuer URL, client ID and client secret)
  # can also come from environment variables or from config/redmine_oidc.yml,
  # so that the client secret does not have to be stored in the database.
  # Priority: environment variable > YAML file > database (admin UI).
  module Configuration
    DEFAULTS = {
      'issuer_url'                 => '',
      'client_identifier'          => '',
      'client_secret'              => '',
      'scopes'                     => 'openid email profile',
      'button_label'               => 'Sign in with OpenID Connect',
      'oidc_auto_login'            => '0',
      'oidc_primary_login'         => '0',
      'auto_registration'          => '0',
      'auto_registration_activate' => '1',
      'email_matching'             => '1',
      'require_email_verified'     => '1',
      'claim_firstname'            => 'given_name',
      'claim_lastname'             => 'family_name',
      'twofa_mode'                 => 'enforce',
      'acr_values'                 => '',
      'extra_authorize_params'     => '',
      'rp_initiated_logout'        => '0',
      'post_logout_redirect_uri'   => ''
    }.freeze

    EXTERNAL_KEYS = {
      'issuer_url'        => 'REDMINE_OIDC_ISSUER_URL',
      'client_identifier' => 'REDMINE_OIDC_CLIENT_ID',
      'client_secret'     => 'REDMINE_OIDC_CLIENT_SECRET'
    }.freeze

    TWOFA_MODES = %w[enforce bypass].freeze

    class << self
      def settings
        stored = Setting.plugin_redmine_oidc
        stored = stored.respond_to?(:to_h) ? stored.to_h.stringify_keys : {}
        merged = DEFAULTS.merge(stored.compact)
        EXTERNAL_KEYS.each_key do |key|
          value = external_value(key)
          merged[key] = value if value.present?
        end
        merged
      end

      def [](key)
        settings[key.to_s]
      end

      def flag?(key)
        self[key].to_s == '1'
      end

      def issuer_url
        self['issuer_url'].to_s.strip.chomp('/')
      end

      def configured?
        s = settings
        s['issuer_url'].present? && s['client_identifier'].present? && s['client_secret'].present?
      end

      def twofa_bypass?
        self['twofa_mode'].to_s == 'bypass'
      end

      # :env, :file or nil when the value comes from the database
      def external_source(key)
        key = key.to_s
        return :env if ENV[EXTERNAL_KEYS[key].to_s].present?
        return :file if yaml_config[key].present?

        nil
      end

      def yaml_config_path
        Rails.root.join('config', 'redmine_oidc.yml')
      end

      private

      def external_value(key)
        env_name = EXTERNAL_KEYS[key]
        return nil unless env_name

        ENV[env_name].presence || yaml_config[key].presence
      end

      # The file may be flat or have one section per Rails environment.
      # It is re-read only when its modification time changes.
      def yaml_config
        path = yaml_config_path
        return {} unless File.file?(path)

        mtime = File.mtime(path)
        return @yaml_config if @yaml_config && @yaml_config_mtime == mtime

        data = YAML.safe_load_file(path) || {}
        data = data[Rails.env] if data.is_a?(Hash) && data[Rails.env].is_a?(Hash)
        @yaml_config_mtime = mtime
        @yaml_config = data.is_a?(Hash) ? data.to_h { |k, v| [k.to_s, v.to_s] } : {}
      rescue StandardError => e
        Rails.logger.error "OIDC: could not read #{path}: #{e.class}: #{e.message}"
        {}
      end
    end
  end
end
