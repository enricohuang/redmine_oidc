# frozen_string_literal: true

class OidcController < ApplicationController
  LOCAL_LOGIN_PARAM = 'local_login'
  FLOW_SESSION_KEY = :oidc_flow
  FLOW_TTL = 600 # seconds a user may spend at the provider
  # The ID token is kept in the (cookie) session only for RP-initiated logout;
  # larger tokens are dropped so that the 4 KB cookie limit is not exceeded.
  MAX_SESSION_ID_TOKEN_BYTES = 2048

  skip_before_action :check_if_login_required, only: [:authorize, :callback]
  skip_before_action :check_password_change, only: [:authorize, :callback]
  skip_before_action :check_twofa_activation, only: [:authorize, :callback]
  before_action :require_login, only: [:link, :unlink]
  before_action :require_admin, only: [:admin_unlink]
  require_sudo_mode :link, :unlink, :admin_unlink

  # GET /oidc/authorize: starts a login
  def authorize
    if User.current.logged?
      redirect_back_or_default my_page_path
      return
    end

    start_flow('login', back_url: params[:back_url])
  end

  # POST /oidc/link: links an OIDC identity to the current user
  def link
    start_flow('link', user_id: User.current.id)
  end

  # GET /oidc/callback: redirect back from the provider
  def callback
    flow = session.delete(FLOW_SESSION_KEY)
    unless valid_flow?(flow)
      fail_flow(l(:oidc_error_invalid_state), flow)
      return
    end

    if params[:error].present?
      error = params[:error].to_s.gsub(/[^\w.\-]/, '')[0, 64]
      logger.warn "OIDC: provider returned error=#{error} from #{request.remote_ip}"
      fail_flow(l(:oidc_error_provider_denied, message: error), flow)
      return
    end

    if params[:code].blank?
      fail_flow(l(:oidc_error_missing_code), flow)
      return
    end

    client = oidc_client
    tokens = client.exchange_code(params[:code].to_s,
                                  redirect_uri: oidc_callback_url,
                                  code_verifier: flow['code_verifier'])
    id_token = tokens['id_token'].to_s
    claims = client.verify_id_token(id_token, nonce: flow['nonce'])
    claims = merge_userinfo(client, claims, tokens['access_token'])

    if flow['mode'] == 'link'
      handle_link(flow, claims)
    else
      handle_login(flow, claims, id_token)
    end
  rescue RedmineOidc::Error => e
    logger.error "OIDC: authentication failed from #{request.remote_ip}: #{e.class.name.demodulize}: #{e.message}"
    fail_flow(l(:oidc_error_callback_failed), flow)
  rescue StandardError => e
    logger.error "OIDC: callback error: #{e.class} - #{e.message}\n#{e.backtrace&.first(5)&.join("\n")}"
    fail_flow(l(:oidc_error_callback_failed), flow)
  end

  def unlink
    link = User.current.oidc_user_links.find_by(id: params[:id])
    if link
      link.destroy
      logger.info "OIDC: '#{User.current.login}' unlinked #{link.issuer} / #{link.uid}"
      flash[:notice] = l(:oidc_notice_unlinked)
    else
      flash[:warning] = l(:oidc_warning_not_linked)
    end
    redirect_to my_account_path
  end

  def admin_unlink
    link = OidcUserLink.find_by(id: params[:id])
    if link
      target_user = link.user
      link.destroy
      logger.info "OIDC: admin '#{User.current.login}' unlinked #{link.issuer} / #{link.uid} from '#{target_user&.login}'"
      flash[:notice] = l(:oidc_admin_notice_unlinked)
      redirect_to edit_user_path(target_user)
    else
      flash[:warning] = l(:oidc_warning_not_linked)
      redirect_to users_path
    end
  end

  # Default URL options for generating URLs based on host_name and protocol
  # defined in application settings, so that the redirect URI is the one
  # registered at the provider even behind a reverse proxy.
  def self.default_url_options
    options = {:protocol => Setting.protocol}
    if Setting.host_name.to_s =~ /\A(https?\:\/\/)?(.+?)(\:(\d+))?(\/.+)?\z/i
      host, port, prefix = $2, $4, $5
      options.merge!(
        {
          :host => host, :port => port, :script_name => prefix
        }
      )
    else
      options[:host] = Setting.host_name
    end
    options
  end

  private

  def oidc_config
    RedmineOidc::Configuration
  end

  def oidc_client
    @oidc_client ||= RedmineOidc::OidcClient.new
  end

  def start_flow(mode, back_url: nil, user_id: nil)
    back_url = validate_back_url(back_url.to_s) || nil
    client = oidc_client
    unless client.configured?
      flash[:error] = l(:oidc_error_not_configured)
      redirect_to(mode == 'link' ? my_account_path : login_redirect_path(back_url))
      return
    end

    state = SecureRandom.urlsafe_base64(32)
    nonce = SecureRandom.urlsafe_base64(32)
    code_verifier = RedmineOidc::OidcClient.generate_code_verifier
    url = client.authorization_url(redirect_uri: oidc_callback_url, state: state,
                                   nonce: nonce, code_verifier: code_verifier)

    session[FLOW_SESSION_KEY] = {
      'state' => state,
      'nonce' => nonce,
      'code_verifier' => code_verifier,
      'mode' => mode,
      'user_id' => user_id,
      'back_url' => back_url,
      'started_at' => Time.now.to_i
    }.compact
    redirect_to url, allow_other_host: true
  rescue RedmineOidc::Error => e
    logger.error "OIDC: could not start authentication: #{e.message}"
    flash[:error] = l(:oidc_error_provider_unreachable)
    redirect_to(mode == 'link' ? my_account_path : login_redirect_path(back_url))
  end

  def valid_flow?(flow)
    return false unless flow.is_a?(Hash)
    return false if params[:state].blank? || flow['state'].blank?
    return false unless ActiveSupport::SecurityUtils.secure_compare(params[:state].to_s, flow['state'].to_s)

    Time.now.to_i - flow['started_at'].to_i <= FLOW_TTL
  end

  def fail_flow(message, flow)
    flash[:error] = message
    if flow.is_a?(Hash) && flow['mode'] == 'link' && User.current.logged?
      redirect_to my_account_path
    else
      redirect_to login_redirect_path(flow.is_a?(Hash) ? flow['back_url'] : nil)
    end
  end

  # Adds the userinfo claims to the ID token claims. The userinfo response is
  # only used when its sub is the one of the verified ID token (OIDC Core 5.3.2).
  def merge_userinfo(client, claims, access_token)
    return claims if access_token.blank?

    info = begin
      client.userinfo(access_token)
    rescue RedmineOidc::ProviderError => e
      logger.warn "OIDC: userinfo request failed, using ID token claims only: #{e.message}"
      nil
    end
    return claims if info.nil?

    unless info['sub'].present? && ActiveSupport::SecurityUtils.secure_compare(info['sub'].to_s, claims['sub'].to_s)
      raise RedmineOidc::ValidationError, 'userinfo sub does not match the ID token sub'
    end

    protected_claims = %w[iss sub aud exp iat nbf nonce acr amr azp auth_time sid]
    claims.merge(info.except(*protected_claims))
  end

  def handle_link(flow, claims)
    user = User.current
    unless user.logged? && user.id == flow['user_id']
      fail_flow(l(:oidc_error_invalid_state), flow)
      return
    end

    issuer = oidc_client.issuer_url
    uid = claims['sub'].to_s
    existing = OidcUserLink.find_by(issuer: issuer, uid: uid)
    if existing
      if existing.user_id == user.id
        flash[:notice] = l(:oidc_notice_already_linked)
      else
        logger.warn "OIDC: '#{user.login}' tried to link #{issuer} / #{uid}, already linked to user ##{existing.user_id}"
        flash[:error] = l(:oidc_error_uid_taken)
      end
    else
      OidcUserLink.create!(user: user, issuer: issuer, uid: uid)
      logger.info "OIDC: '#{user.login}' linked #{issuer} / #{uid}"
      flash[:notice] = l(:oidc_notice_linked)
    end
    redirect_to my_account_path
  end

  def handle_login(flow, claims, id_token)
    issuer = oidc_client.issuer_url
    uid = claims['sub'].to_s
    back_url = flow['back_url']
    new_link = false

    # 1. issuer + sub link
    user = OidcUserLink.find_by(issuer: issuer, uid: uid)&.user

    # 2. existing account with the same (verified) email address
    email = trusted_email(claims)
    if user.nil? && email && oidc_config.flag?('email_matching')
      candidate = User.find_by_mail(email)
      if candidate && candidate.oidc_user_links.where(issuer: issuer).exists?
        # The account is already bound to another identity of this provider:
        # do not silently add a second one.
        logger.warn "OIDC: email match for '#{candidate.login}' ignored, the account is linked to another #{issuer} identity"
      elsif candidate
        user = candidate
        new_link = true
      end
    end

    # 3. new account
    if user.nil? && email && oidc_config.flag?('auto_registration')
      user = auto_register_user(claims, email)
      unless user
        fail_flow(l(:oidc_error_auto_register_failed), flow)
        return
      end
      OidcUserLink.create!(user: user, issuer: issuer, uid: uid)
      unless user.active?
        Mailer.deliver_account_activation_request(user)
        flash[:notice] = l(:oidc_notice_account_pending)
        redirect_to signin_path
        return
      end
    end

    if user.nil?
      logger.warn "OIDC: no Redmine account for #{issuer} / #{uid}#{' (email not verified)' if claims['email'].present? && email.nil?}"
      fail_flow(l(:oidc_error_no_matching_user), flow)
      return
    end

    unless user.active?
      logger.warn "OIDC: login refused for non-active account '#{user.login}' (status #{user.status})"
      fail_flow(l(:oidc_error_user_inactive), flow)
      return
    end

    if new_link
      OidcUserLink.create!(user: user, issuer: issuer, uid: uid)
      logger.info "OIDC: linked #{issuer} / #{uid} to '#{user.login}' by email address"
    end

    oidc_session = {'id_token' => session_id_token(id_token)}.compact
    if user.twofa_active? && !oidc_config.twofa_bypass?
      start_redmine_twofa(user, back_url, oidc_session)
    else
      params[:back_url] = back_url if back_url.present?
      successful_authentication(user, oidc_session)
    end
  end

  # The email claim is only trusted when the provider states that the address
  # was verified, unless the administrator disabled this check.
  def trusted_email(claims)
    email = claims['email'].to_s.strip
    return nil if email.empty?
    return email unless oidc_config.flag?('require_email_verified')

    verified = claims['email_verified']
    verified == true || verified.to_s.casecmp('true').zero? ? email : nil
  end

  def session_id_token(id_token)
    id_token.present? && id_token.bytesize <= MAX_SESSION_ID_TOKEN_BYTES ? id_token : nil
  end

  # Hands over to Redmine's own two-factor authentication. The OIDC session
  # data is restored by AccountControllerPatch once the code is verified.
  def start_redmine_twofa(user, back_url, oidc_session)
    reset_session
    token = Token.create!(user: user, action: 'twofa_session')
    session[:twofa_session_token] = token.value
    session[:twofa_tries_counter] = 1
    session[:twofa_back_url] = back_url
    session[:twofa_autologin] = nil
    session[RedmineOidc::SessionData::PENDING_KEY] = oidc_session.merge('user_id' => user.id)

    twofa = Redmine::Twofa.for_user(user)
    flash[:notice] = l('twofa_code_sent') if twofa.send_code(controller: 'account', action: 'twofa')
    redirect_to account_twofa_confirm_path
  end

  def auto_register_user(claims, email)
    login = derive_login(email)
    name_parts = claims['name'].to_s.split(' ', 2)
    firstname = claims[oidc_config['claim_firstname'].to_s].to_s.presence || name_parts.first.presence || login
    lastname = claims[oidc_config['claim_lastname'].to_s].to_s.presence || name_parts.second.presence || '-'

    user = User.new(
      login:     login,
      firstname: firstname[0, 30],
      lastname:  lastname[0, 255],
      mail:      email,
      language:  Setting.default_language
    )
    user.random_password
    if oidc_config.flag?('auto_registration_activate')
      user.activate
      user.last_login_on = Time.now
    else
      user.register
    end

    if user.save
      logger.info "OIDC: auto-registered '#{user.login}' (#{email}), status #{user.status}"
      user
    else
      logger.error "OIDC: auto-registration failed for #{email}: #{user.errors.full_messages.join(', ')}"
      nil
    end
  end

  def derive_login(email)
    base = email.split('@').first.to_s
    base = base.gsub(/[^a-z0-9_\-@.]/i, '')
    base = 'user' if base.blank?

    limit = User::LOGIN_LENGTH_LIMIT
    base = base[0, limit]

    login = base
    counter = 1
    while User.find_by_login(login)
      suffix = counter.to_s
      login = "#{base[0, limit - suffix.length]}#{suffix}"
      counter += 1
    end
    login
  end

  def successful_authentication(user, oidc_session)
    logger.info "OIDC: Successful authentication for '#{user.login}' from #{request.remote_ip}"
    user.update_last_login_on!
    self.logged_user = user # resets the session (session fixation)
    RedmineOidc::SessionData.mark(session, oidc_session['id_token'])
    update_sudo_timestamp!
    call_hook(:controller_account_success_authentication_after, {user: user})
    redirect_back_or_default my_page_path
  end

  def login_redirect_path(back_url = nil)
    redirect_params = {}
    redirect_params[LOCAL_LOGIN_PARAM] = '1' if oidc_config.flag?('oidc_auto_login')
    redirect_params[:back_url] = back_url if back_url.present?
    signin_path(redirect_params)
  end
end
