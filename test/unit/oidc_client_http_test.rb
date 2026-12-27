# frozen_string_literal: true

require File.expand_path('../test_helper', __dir__)
require 'webrick'

# Exercises the real HTTP code paths against a small provider running on the
# loopback interface (plain HTTP is only accepted for loopback addresses).
class RedmineOidcClientHttpTest < ActiveSupport::TestCase
  include OidcTestHelper

  def setup
    @requests = []
    @server = WEBrick::HTTPServer.new(BindAddress: '127.0.0.1', Port: 0,
                                      Logger: WEBrick::Log.new(File::NULL), AccessLog: [])
    @issuer = "http://127.0.0.1:#{@server.config[:Port]}"
    mount_provider
    @thread = Thread.new { @server.start }
    configure_oidc('issuer_url' => @issuer)
    @client = RedmineOidc::OidcClient.new
  end

  def teardown
    @server.shutdown
    @thread.join(5)
  end

  def mount_provider
    json = lambda do |res, body, status = 200|
      res.status = status
      res['Content-Type'] = 'application/json'
      res.body = JSON.generate(body)
    end

    @server.mount_proc('/.well-known/openid-configuration') do |_req, res|
      json.call(res, discovery_document(
        'issuer'                 => @issuer,
        'authorization_endpoint' => "#{@issuer}/authorize",
        'token_endpoint'         => "#{@issuer}/token",
        'userinfo_endpoint'      => "#{@issuer}/userinfo",
        'jwks_uri'               => "#{@issuer}/jwks",
        'end_session_endpoint'   => "#{@issuer}/logout",
        'token_endpoint_auth_methods_supported' => ['client_secret_basic']
      ))
    end
    @server.mount_proc('/jwks') { |_req, res| json.call(res, jwks_document) }
    @server.mount_proc('/token') do |req, res|
      @requests << req
      form = URI.decode_www_form(req.body.to_s).to_h
      if form['code'] == 'good-code'
        claims = id_token_claims('iss' => @issuer, 'nonce' => 'n-1')
        json.call(res, 'access_token' => 'at-1', 'token_type' => 'Bearer', 'id_token' => sign_id_token(claims))
      else
        json.call(res, {'error' => 'invalid_grant', 'error_description' => 'code=secret-value'}, 400)
      end
    end
    @server.mount_proc('/userinfo') do |req, res|
      if req['Authorization'] == 'Bearer at-1'
        json.call(res, 'sub' => 'oidc-subject', 'email' => 'jsmith@somenet.foo', 'email_verified' => true)
      else
        json.call(res, {'error' => 'invalid_token'}, 401)
      end
    end
    @server.mount_proc('/broken') do |_req, res|
      res['Content-Type'] = 'text/html'
      res.body = '<html>oops</html>'
    end
  end

  def test_full_exchange_over_http
    tokens = @client.exchange_code('good-code', redirect_uri: 'https://redmine.example/oidc/callback', code_verifier: 'verifier-1')

    request = @requests.last
    form = URI.decode_www_form(request.body).to_h
    assert_equal 'authorization_code', form['grant_type']
    assert_equal 'verifier-1', form['code_verifier']
    assert_equal 'https://redmine.example/oidc/callback', form['redirect_uri']
    assert_nil form['client_secret']
    assert_equal "Basic #{["#{OidcTestHelper::CLIENT_ID}:#{OidcTestHelper::CLIENT_SECRET}"].pack('m0')}", request['Authorization']

    claims = @client.verify_id_token(tokens['id_token'], nonce: 'n-1')
    assert_equal 'oidc-subject', claims['sub']

    info = @client.userinfo(tokens['access_token'])
    assert_equal 'jsmith@somenet.foo', info['email']
  end

  def test_token_error_reports_only_the_error_code
    error = assert_raises(RedmineOidc::ProviderError) do
      @client.exchange_code('bad-code', redirect_uri: 'https://r/cb', code_verifier: 'v')
    end
    assert_match(/HTTP 400 \(invalid_grant\)/, error.message)
    assert_not_includes error.message, 'secret-value'
  end

  def test_invalid_access_token_is_reported
    assert_raises(RedmineOidc::ProviderError) { @client.userinfo('wrong') }
  end

  def test_non_json_response_is_reported
    error = assert_raises(RedmineOidc::ProviderError) do
      @client.send(:request_json, URI.parse("#{@issuer}/broken"), Net::HTTP::Get)
    end
    assert_match(/invalid JSON/, error.message)
  end

  def test_unreachable_provider_is_reported
    port = @server.config[:Port]
    teardown
    configure_oidc('issuer_url' => "http://127.0.0.1:#{port}")
    error = assert_raises(RedmineOidc::ProviderError) { RedmineOidc::OidcClient.new.discovery }
    assert_match(/could not reach/, error.message)
    @server = WEBrick::HTTPServer.new(BindAddress: '127.0.0.1', Port: 0, Logger: WEBrick::Log.new(File::NULL), AccessLog: [])
    @thread = Thread.new { @server.start }
  end
end
