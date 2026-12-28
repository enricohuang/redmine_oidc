# frozen_string_literal: true

require 'jwt'

module RedmineOidc
  # Validates an ID token as required by OpenID Connect Core 3.1.3.7:
  # signature (provider JWKS), iss, aud, azp, exp, iat, nonce and, when
  # configured, acr.
  class IdTokenVerifier
    # Asymmetric algorithms only: "none" and HMAC algorithms are never accepted.
    SUPPORTED_ALGORITHMS = %w[RS256 RS384 RS512 PS256 PS384 PS512 ES256 ES384 ES512].freeze
    SUPPORTED_KEY_TYPES = %w[RSA EC].freeze
    LEEWAY = 60 # seconds of clock skew tolerated on exp / iat

    def initialize(client)
      @client = client
    end

    def verify!(id_token, nonce:)
      raise ValidationError, 'the token response contains no ID token' if id_token.blank?

      payload, _header = JWT.decode(
        id_token, nil, true,
        algorithms: algorithms,
        jwks: method(:load_jwks),
        allow_nil_kid: true,
        iss: @client.issuer, verify_iss: true,
        aud: @client.client_id, verify_aud: true,
        verify_expiration: true, verify_iat: true, leeway: LEEWAY,
        required_claims: %w[iss sub aud exp iat]
      )
      verify_azp!(payload)
      verify_nonce!(payload, nonce)
      verify_acr!(payload)
      raise ValidationError, 'ID token has an empty sub claim' if payload['sub'].to_s.empty?

      payload
    rescue JWT::DecodeError => e
      raise ValidationError, "ID token rejected (#{e.class.name.demodulize}: #{e.message})"
    end

    private

    def algorithms
      published = Array(@client.discovery['id_token_signing_alg_values_supported'])
      allowed = published & SUPPORTED_ALGORITHMS
      # RS256 is the default algorithm defined by OIDC Discovery.
      allowed.empty? ? ['RS256'] : allowed
    end

    # Called by the jwt gem; options[:kid_not_found] is set when the token is
    # signed with a key that is not in the cached set (key rotation).
    def load_jwks(options = {})
      document = @client.jwks(force_refresh: options[:kid_not_found] ? true : false)
      keys = Array(document['keys']).select do |key|
        key.is_a?(Hash) &&
          SUPPORTED_KEY_TYPES.include?(key['kty']) &&
          (key['use'].nil? || key['use'] == 'sig')
      end
      {'keys' => keys}
    end

    # OIDC Core 3.1.3.7 (4)(5)
    def verify_azp!(payload)
      audiences = Array(payload['aud'])
      azp = payload['azp']
      if audiences.size > 1 && azp.nil?
        raise ValidationError, 'ID token has several audiences but no azp claim'
      end
      return if azp.nil? || azp == @client.client_id

      raise ValidationError, 'ID token azp claim does not match the client ID'
    end

    def verify_nonce!(payload, expected)
      actual = payload['nonce'].to_s
      return if expected.present? && actual.present? &&
                ActiveSupport::SecurityUtils.secure_compare(actual, expected.to_s)

      raise ValidationError, 'ID token nonce does not match the authentication request'
    end

    def verify_acr!(payload)
      required = @client.acr_values
      return if required.empty? || required.include?(payload['acr'].to_s)

      raise ValidationError, "ID token acr #{payload['acr'].inspect} is not one of the required values"
    end
  end
end
