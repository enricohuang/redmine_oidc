# frozen_string_literal: true

module RedmineOidc
  # Keys stored in the Redmine session for users who signed in with OIDC.
  module SessionData
    LOGIN_KEY    = :oidc_login
    ID_TOKEN_KEY = :oidc_id_token
    # Set while Redmine's two-factor authentication is in progress
    PENDING_KEY  = :oidc_pending_login

    class << self
      def mark(session, id_token)
        session[LOGIN_KEY] = true
        session[ID_TOKEN_KEY] = id_token if id_token.present?
      end

      def oidc_login?(session)
        session[LOGIN_KEY] == true
      end

      def id_token(session)
        session[ID_TOKEN_KEY].presence
      end
    end
  end
end
