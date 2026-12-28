# frozen_string_literal: true

module RedmineOidc
  # Prepended to AccountController (see init.rb).
  module AccountControllerPatch
    # GET /login: optionally start the OIDC flow right away.
    # /login?local_login=1 always shows the local login form.
    def login
      if request.get? && Configuration.flag?('oidc_auto_login') && Configuration.configured? &&
         params[:local_login].blank? && !User.current.logged?
        redirect_to oidc_authorize_path(back_url: params[:back_url])
      else
        super
      end
    end

    # POST /logout: optionally also end the session at the provider
    # (OpenID Connect RP-Initiated Logout).
    def logout
      url = rp_logout_url if request.post? && User.current.logged?
      if url
        logout_user
        redirect_to url, allow_other_host: true
      else
        super
      end
    end

    private

    # Called after the password or the two-factor code was verified. When the
    # user came from OIDC and went through Redmine's two-factor
    # authentication, restore the OIDC session data that reset_session removed.
    def successful_authentication(user)
      pending = session.delete(SessionData::PENDING_KEY)
      super
      if pending.is_a?(Hash) && pending['user_id'] == user.id
        SessionData.mark(session, pending['id_token'])
      end
    end

    def rp_logout_url
      return nil unless SessionData.oidc_login?(session)
      return nil unless Configuration.flag?('rp_initiated_logout') && Configuration.configured?

      OidcClient.new.end_session_url(
        post_logout_redirect_uri: Configuration['post_logout_redirect_uri'].presence || home_url,
        id_token_hint: SessionData.id_token(session)
      )
    rescue RedmineOidc::Error => e
      logger.warn "OIDC: RP-initiated logout skipped: #{e.message}"
      nil
    end
  end
end
