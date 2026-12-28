# frozen_string_literal: true

module RedmineOidc
  class Error < StandardError; end

  # The provider could not be reached or returned an unexpected response.
  class ProviderError < Error; end

  # A token or a response failed validation (signature, issuer, nonce, ...).
  class ValidationError < Error; end
end
