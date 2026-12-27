# frozen_string_literal: true

# Files under lib/ are autoloaded by Redmine (Zeitwerk), so they are referenced
# by constant here instead of being required.

Redmine::Plugin.register :redmine_oidc do
  name 'Redmine OIDC'
  author 'Redmine OIDC Plugin'
  description 'OpenID Connect single sign-on for Redmine. Works with Google, Microsoft, and any OIDC-compliant provider.'
  version '2.0.0'
  url 'https://github.com/nesuke-se/redmine_oidc'
  requires_redmine version_or_higher: '6.0.0'

  settings default: RedmineOidc::Configuration::DEFAULTS,
           partial: 'settings/redmine_oidc_settings'
end

# Registers the view hook listener
RedmineOidc::Hooks.instance

unless User.reflect_on_association(:oidc_user_links)
  User.has_many :oidc_user_links, dependent: :destroy
end

{
  AccountController     => RedmineOidc::AccountControllerPatch,
  ApplicationController => RedmineOidc::ApplicationControllerPatch,
  SettingsController    => RedmineOidc::SettingsControllerPatch
}.each do |klass, patch|
  klass.prepend(patch) unless klass.ancestors.include?(patch)
end
