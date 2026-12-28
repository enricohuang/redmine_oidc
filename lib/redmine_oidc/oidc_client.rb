# frozen_string_literal: true

require 'net/http'
require 'json'
require 'uri'
require 'digest'
require 'openssl'
require 'securerandom'

module RedmineOidc
  # Talks to the OpenID Connect provider: discovery, authorization request,
  # token exchange, userinfo, JWKS and RP-initiated logout.
  class OidcClient
    TIMEOUT = 10
    CACHE_TTL = 3600            # seconds; discovery document and JWKS
    JWKS_REFRESH_INTERVAL = 300 # seconds; minimum delay between forced JWKS reloads

    # Parameters that the "extra authorize parameters" setting may not override.
    RESERVED_AUTHORIZE_PARAMS = %w[
      response_type client_id redirect_uri scope state nonce
      code_challenge code_challenge_method acr_values claims request request_uri
    ].freeze

    LOOPBACK_HOSTS = %w[localhost 127.0.0.1 ::1 [::1]].freeze

    attr_reader :issuer_url, :client_id, :client_secret, :scopes, :acr_values

    def self.generate_code_verifier
      SecureRandom.urlsafe_base64(64)
    end

    def self.code_challenge(verifier)
      base64url(Digest::SHA256.digest(verifier))
    end

    def self.base64url(bytes)
      [bytes].pack('m0').tr('+/', '-_').delete('=')
    end

    def initialize(config = RedmineOidc::Configuration)
      @issuer_url    = config.issuer_url
      @client_id     = config['client_identifier'].to_s.strip
      @client_secret = config['client_secret'].to_s
      @scopes        = normalize_scopes(config['scopes'])
      @acr_values    = config['acr_values'].to_s.split
      @extra_params  = parse_extra_params(config['extra_authorize_params'])
    end

    def configured?
      @issuer_url.present? && @client_id.present? && @client_secret.present?
    end

    def discovery
      @discovery ||= cached('discovery') { fetch_discovery }
    end

    # The issuer as published by the provider: the value ID tokens must carry.
    def issuer
      discovery['issuer']
    end

    def authorization_url(redirect_uri:, state:, nonce:, code_verifier:)
      params = @extra_params.merge(
        'response_type'         => 'code',
        'client_id'             => @client_id,
        'redirect_uri'          => redirect_uri,
        'scope'                 => @scopes,
        'state'                 => state,
        'nonce'                 => nonce,
        'code_challenge'        => self.class.code_challenge(code_verifier),
        'code_challenge_method' => 'S256'
      )
      if @acr_values.any?
        # acr_values alone is only a "voluntary" request (OIDC Core 3.1.2.1),
        # so the acr claim is also requested as essential. The returned acr is
        # checked by IdTokenVerifier.
        params['acr_values'] = @acr_values.join(' ')
        params['claims'] = JSON.generate('id_token' => {'acr' => {'essential' => true, 'values' => @acr_values}})
      end
      append_query(endpoint!('authorization_endpoint'), params)
    end

    def exchange_code(code, redirect_uri:, code_verifier:)
      uri = parse_endpoint(endpoint!('token_endpoint'))
      form = {
        'grant_type'    => 'authorization_code',
        'code'          => code,
        'redirect_uri'  => redirect_uri,
        'code_verifier' => code_verifier
      }
      headers = {}
      if token_endpoint_auth_method == 'client_secret_post'
        form['client_id'] = @client_id
        form['client_secret'] = @client_secret
      else
        # RFC 6749 2.3.1: credentials are form-encoded before Base64 encoding
        credentials = "#{URI.encode_www_form_component(@client_id)}:#{URI.encode_www_form_component(@client_secret)}"
        headers['Authorization'] = "Basic #{[credentials].pack('m0')}"
      end
      request_json(uri, Net::HTTP::Post, form: form, headers: headers)
    end

    def userinfo(access_token)
      endpoint = discovery['userinfo_endpoint']
      return nil if endpoint.blank?

      request_json(parse_endpoint(endpoint), Net::HTTP::Get, headers: {'Authorization' => "Bearer #{access_token}"})
    end

    # Returns the verified ID token claims.
    def verify_id_token(id_token, nonce:)
      IdTokenVerifier.new(self).verify!(id_token, nonce: nonce)
    end

    def jwks(force_refresh: false)
      if force_refresh && jwks_refresh_allowed?
        @jwks = fetch_jwks
        Rails.cache.write(cache_key('jwks'), @jwks, expires_in: CACHE_TTL)
        return @jwks
      end
      @jwks ||= cached('jwks') { fetch_jwks }
    end

    # nil when the provider does not support RP-initiated logout.
    def end_session_url(post_logout_redirect_uri:, id_token_hint: nil)
      endpoint = discovery['end_session_endpoint']
      return nil if endpoint.blank?

      parse_endpoint(endpoint)
      params = {'client_id' => @client_id, 'post_logout_redirect_uri' => post_logout_redirect_uri}
      params['id_token_hint'] = id_token_hint if id_token_hint.present?
      append_query(endpoint, params)
    end

    private

    def normalize_scopes(value)
      scopes = value.to_s.split(/[\s,]+/).reject(&:blank?)
      scopes = %w[openid email profile] if scopes.empty?
      scopes.unshift('openid') unless scopes.include?('openid')
      scopes.uniq.join(' ')
    end

    # One "key=value" per line or separated by "&".
    def parse_extra_params(value)
      value.to_s.split(/[\r\n&]+/).each_with_object({}) do |pair, params|
        key, val = pair.split('=', 2)
        key = key.to_s.strip
        next if key.empty? || RESERVED_AUTHORIZE_PARAMS.include?(key)

        params[key] = val.to_s.strip
      end
    end

    def token_endpoint_auth_method
      supported = Array(discovery['token_endpoint_auth_methods_supported'])
      # Keep client_secret_post (the behaviour of earlier versions) when the
      # provider supports it, otherwise use client_secret_basic, which is the
      # default defined by OIDC Discovery.
      supported.include?('client_secret_post') ? 'client_secret_post' : 'client_secret_basic'
    end

    def fetch_discovery
      raise ProviderError, 'issuer URL is not configured' if @issuer_url.blank?

      document = request_json(parse_endpoint("#{@issuer_url}/.well-known/openid-configuration"), Net::HTTP::Get)
      published = document['issuer'].to_s
      # OIDC Discovery 4.3: the issuer in the document must match the issuer
      # the client was configured with (protects against mix-up attacks).
      if published.blank? || published.chomp('/') != @issuer_url
        raise ProviderError, "issuer mismatch in discovery document (configured #{@issuer_url}, published #{published.inspect})"
      end

      %w[authorization_endpoint token_endpoint jwks_uri].each do |key|
        raise ProviderError, "discovery document has no #{key}" if document[key].blank?

        parse_endpoint(document[key])
      end
      document
    end

    def fetch_jwks
      document = request_json(parse_endpoint(endpoint!('jwks_uri')), Net::HTTP::Get)
      raise ProviderError, 'JWKS has no keys' unless document['keys'].is_a?(Array)

      document
    end

    def jwks_refresh_allowed?
      key = cache_key('jwks_refreshed_at')
      return false if Rails.cache.read(key)

      Rails.cache.write(key, Time.now.to_i, expires_in: JWKS_REFRESH_INTERVAL)
      true
    end

    def endpoint!(key)
      value = discovery[key]
      raise ProviderError, "discovery document has no #{key}" if value.blank?

      value
    end

    # Only HTTPS is accepted, except for loopback addresses (local testing).
    def parse_endpoint(url)
      uri = URI.parse(url.to_s)
      unless uri.is_a?(URI::HTTP) && uri.host.present?
        raise ProviderError, "invalid endpoint URL: #{url.inspect}"
      end
      unless uri.scheme == 'https' || LOOPBACK_HOSTS.include?(uri.host)
        raise ProviderError, "endpoint must use https: #{url}"
      end

      uri
    rescue URI::InvalidURIError
      raise ProviderError, "invalid endpoint URL: #{url.inspect}"
    end

    def append_query(url, params)
      separator = url.include?('?') ? '&' : '?'
      "#{url}#{separator}#{URI.encode_www_form(params)}"
    end

    def request_json(uri, request_class, form: nil, headers: {})
      request = request_class.new(uri)
      request['Accept'] = 'application/json'
      headers.each { |name, value| request[name] = value }
      request.set_form_data(form) if form

      response = Net::HTTP.start(uri.host, uri.port,
                                 use_ssl: uri.scheme == 'https',
                                 open_timeout: TIMEOUT, read_timeout: TIMEOUT) do |http|
        http.request(request)
      end
      unless response.is_a?(Net::HTTPSuccess)
        raise ProviderError, "#{uri.host}#{uri.path} responded with HTTP #{response.code}#{oauth_error(response)}"
      end

      json = JSON.parse(response.body.to_s)
      raise ProviderError, "unexpected response from #{uri.host}#{uri.path}" unless json.is_a?(Hash)

      json
    rescue JSON::ParserError
      raise ProviderError, "invalid JSON from #{uri.host}#{uri.path}"
    rescue SocketError, Timeout::Error, SystemCallError, IOError, OpenSSL::SSL::SSLError,
           Net::ProtocolError, Net::HTTPBadResponse => e
      raise ProviderError, "could not reach #{uri.host}: #{e.class}: #{e.message}"
    end

    # Only the OAuth error code is reported: descriptions may echo request data.
    def oauth_error(response)
      code = JSON.parse(response.body.to_s)['error'] rescue nil
      code.is_a?(String) ? " (#{code.gsub(/[^\w.\-]/, '')[0, 64]})" : ''
    end

    def cached(name, &)
      Rails.cache.fetch(cache_key(name), expires_in: CACHE_TTL, &)
    end

    def cache_key(name)
      "redmine_oidc/#{name}/#{Digest::SHA256.hexdigest(@issuer_url)}"
    end
  end
end
