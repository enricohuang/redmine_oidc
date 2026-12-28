# frozen_string_literal: true

module RedmineOidc
  # Prepended to SettingsController (see init.rb).
  #
  # The settings form never sends the stored client secret back to the browser,
  # so an empty secret field means "keep the current secret".
  module SettingsControllerPatch
    def plugin
      if request.post? && params[:id].to_s == 'redmine_oidc' && params[:settings].respond_to?(:key?)
        submitted = params[:settings]
        if submitted.delete(:client_secret_clear) == '1'
          submitted[:client_secret] = ''
        elsif submitted[:client_secret].blank?
          stored = Setting.plugin_redmine_oidc
          submitted[:client_secret] = stored.respond_to?(:[]) ? stored['client_secret'].to_s : ''
        end
      end
      super
    end
  end
end
