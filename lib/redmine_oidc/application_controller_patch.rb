# frozen_string_literal: true

module RedmineOidc
  # Prepended to ApplicationController (see init.rb).
  module ApplicationControllerPatch
    # With the "trust the provider" two-factor mode, users who signed in with
    # OIDC are not forced to set up Redmine's two-factor authentication.
    def check_twofa_activation
      if SessionData.oidc_login?(session) && Configuration.twofa_bypass?
        session.delete(:must_activate_twofa)
      end
      super
    end
  end
end
