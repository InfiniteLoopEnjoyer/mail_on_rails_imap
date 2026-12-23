# frozen_string_literal: true

require "test_helper"
require "socket"
require "openssl"
require "mail_on_rails/imap_server"
require "mail_on_rails/imap/store/memory"

# The plaintext listener and the STARTTLS upgrade on it. Every other wire
# suite builds sessions with spec tls: :implicit, so the whole "credentials
# are refused until the channel is encrypted" half of the server is only
# exercised here.
class StarttlsTest < Minitest::Test
  EMAIL = "user@example.test"
  PASSWORD = "pw-123456"

  # One self-signed pair for the whole suite; generating RSA keys per test
  # dominates the runtime otherwise.
  def self.tls_context
    @tls_context ||= MailOnRails::Netserv::Tls.context(MailOnRails::Netserv::Tls.generate_self_signed)
  end

  def setup
    @store = MailOnRails::Imap::Store::Memory.new
    @account_id = @store.add_account(email: EMAIL, password: PASSWORD)
    @store.append(@account_id, "INBOX", "From: a@b.test\r\nSubject: hi\r\n\r\nx\r\n", [], nil)
    @cleanup = []
  end

  def teardown
    @cleanup.each { |c| c.call rescue nil }
  end

  # A session on a plaintext (STARTTLS-capable) listener. tls_ctx nil
  # models a listener with no TLS material at all.
  def plaintext_session(tls_ctx: self.class.tls_context, spec: {})
    server = TCPServer.new("127.0.0.1", 0)
    client = TCPSocket.new("127.0.0.1", server.addr[1])
    client.timeout = 5
    session_socket = server.accept
    thread = Thread.new do
      MailOnRails::ImapServer::Session.new(session_socket, @store, { tls: :starttls }.merge(spec), tls_ctx).run
    end
    @cleanup << -> { client.close }
    @cleanup << -> { thread.join(5) }
    @cleanup << -> { server.close }
    client
  end

  def tls_connect(socket)
    ctx = OpenSSL::SSL::SSLContext.new
    ctx.verify_mode = OpenSSL::SSL::VERIFY_NONE
    tls = OpenSSL::SSL::SSLSocket.new(socket, ctx)
    tls.sync_close = true
    tls.connect
    tls
  end

  def read_until_tagged(client, tag)
    lines = []
    while (line = client.gets("\r\n"))
      lines << line
      break if line.start_with?("#{tag} ")
    end
    lines.join
  end

  def command(client, tag, line)
    client.write("#{tag} #{line}\r\n")
    read_until_tagged(client, tag)
  end

  # -- capability advertisement ----------------------------------------------

  test "plaintext greeting advertises starttls and logindisabled but no auth mechanisms" do
    greeting = plaintext_session.gets("\r\n")
    assert_match(/STARTTLS/, greeting)
    assert_match(/LOGINDISABLED/, greeting)
    refute_match(/AUTH=PLAIN/, greeting)
    refute_match(/AUTH=SCRAM-SHA-256/, greeting)
  end

  test "a listener with no tls material still advertises logindisabled and offers no starttls" do
    greeting = plaintext_session(tls_ctx: nil).gets("\r\n")
    assert_match(/LOGINDISABLED/, greeting)
    refute_match(/STARTTLS/, greeting)
  end

  test "capability after starttls drops logindisabled and offers auth mechanisms" do
    client = plaintext_session
    client.gets("\r\n")
    command(client, "a1", "STARTTLS")
    tls = tls_connect(client)

    caps = command(tls, "a2", "CAPABILITY")
    assert_match(/AUTH=PLAIN/, caps)
    assert_match(/AUTH=SCRAM-SHA-256/, caps)
    refute_match(/LOGINDISABLED/, caps)
    refute_match(/STARTTLS/, caps)
  end

  # -- credentials are refused in the clear ----------------------------------

  # Audit 2026-11-17: LOGIN in the clear was refused only once the whole
  # command had been read - and a synchronizing literal is read by asking
  # for it. "+ OK" solicited the password in cleartext, and only then came
  # PRIVACYREQUIRED. The refusal now comes instead of the continuation.
  test "a synchronizing literal in the clear is refused without being solicited" do
    client = plaintext_session
    client.gets("\r\n")
    client.write("a1 LOGIN #{EMAIL} {#{PASSWORD.bytesize}}\r\n")

    assert_equal "a1 NO [PRIVACYREQUIRED] STARTTLS required before sending literals\r\n", client.gets("\r\n")
    # Nothing was waiting for the literal: the next line is a new command.
    assert_match(/\Aa2 OK/, command(client, "a2", "NOOP"))

    client.write("a3 LOGIN {#{EMAIL.bytesize}}\r\n")
    assert_match(/\Aa3 NO \[PRIVACYREQUIRED\]/, client.gets("\r\n"))
  end

  test "after starttls the same literal login works" do
    client = plaintext_session
    client.gets("\r\n")
    command(client, "a1", "STARTTLS")
    tls = tls_connect(client)

    tls.write("a2 LOGIN #{EMAIL} {#{PASSWORD.bytesize}}\r\n")
    assert_match(/\A\+ /, tls.gets("\r\n"))
    tls.write("#{PASSWORD}\r\n")
    assert_match(/\Aa2 OK/, read_until_tagged(tls, "a2"))
  end

  test "login in the clear is refused with privacyrequired" do
    client = plaintext_session
    client.gets("\r\n")
    assert_match(/\Aa1 NO \[PRIVACYREQUIRED\]/, command(client, "a1", "LOGIN #{EMAIL} #{PASSWORD}"))
    # ...and it really did not authenticate.
    assert_match(/\Aa2 NO Not authenticated/, command(client, "a2", "SELECT INBOX"))
  end

  test "authenticate plain in the clear is refused with privacyrequired" do
    client = plaintext_session
    client.gets("\r\n")
    initial = [ "\0#{EMAIL}\0#{PASSWORD}" ].pack("m0")
    assert_match(/\Aa1 NO \[PRIVACYREQUIRED\]/, command(client, "a1", "AUTHENTICATE PLAIN #{initial}"))
    assert_match(/\Aa2 NO Not authenticated/, command(client, "a2", "SELECT INBOX"))
  end

  test "authenticate scram in the clear is refused with privacyrequired" do
    client = plaintext_session
    client.gets("\r\n")
    initial = [ "n,,n=#{EMAIL},r=clientnonce" ].pack("m0")
    assert_match(/\Aa1 NO \[PRIVACYREQUIRED\]/, command(client, "a1", "AUTHENTICATE SCRAM-SHA-256 #{initial}"))
  end

  # A refused plaintext LOGIN must not burn an auth attempt: the credentials
  # were never checked, so this is a client misconfiguration, not a guess.
  test "privacyrequired refusals do not count toward the auth attempt cap" do
    client = plaintext_session
    client.gets("\r\n")
    (MailOnRails::ImapServer::MAX_AUTH_ATTEMPTS + 2).times do |i|
      assert_match(/\Ar#{i} NO \[PRIVACYREQUIRED\]/, command(client, "r#{i}", "LOGIN #{EMAIL} #{PASSWORD}"))
    end
  end

  # -- the upgrade itself ----------------------------------------------------

  test "login succeeds after starttls" do
    client = plaintext_session
    client.gets("\r\n")
    assert_match(/\Aa1 OK Begin TLS/, command(client, "a1", "STARTTLS"))
    tls = tls_connect(client)

    assert_match(/\Aa2 OK/, command(tls, "a2", "LOGIN #{EMAIL} #{PASSWORD}"))
    assert_match(/^\* 1 EXISTS/, command(tls, "a3", "SELECT INBOX"))
  end

  test "starttls is refused when the listener has no tls material" do
    client = plaintext_session(tls_ctx: nil)
    client.gets("\r\n")
    assert_match(/\Aa1 NO TLS not available/, command(client, "a1", "STARTTLS"))
  end

  test "a second starttls inside the tls session is refused" do
    client = plaintext_session
    client.gets("\r\n")
    command(client, "a1", "STARTTLS")
    tls = tls_connect(client)
    assert_match(/\Aa2 NO TLS already active/, command(tls, "a2", "STARTTLS"))
  end

  # The CVE-2011-0411 class: a client pipelines a command behind STARTTLS in
  # the same segment, hoping the server buffers it in the clear and then
  # runs it as though it had arrived encrypted. It must be discarded.
  test "commands pipelined behind starttls are never executed" do
    client = plaintext_session
    client.gets("\r\n")

    # One write, so the LOGIN is already in the server's socket when the
    # handshake begins.
    client.write("a1 STARTTLS\r\na2 LOGIN #{EMAIL} #{PASSWORD}\r\n")
    assert_match(/\Aa1 OK Begin TLS/, client.gets("\r\n"))

    tls = tls_connect(client)

    # The smuggled LOGIN neither ran nor produced a response: the session is
    # still unauthenticated, and the next tagged reply is a3's.
    assert_match(/\Aa3 NO Not authenticated/, command(tls, "a3", "SELECT INBOX"))
  end

  # -- timeouts --------------------------------------------------------------

  def monotonic = Process.clock_gettime(Process::CLOCK_MONOTONIC)

  # True once the server has closed its end (within +seconds+).
  def closed_within?(client, seconds)
    client.timeout = seconds
    client.gets("\r\n").nil?
  rescue IO::TimeoutError
    false
  rescue IOError, SystemCallError
    true
  end

  # A peer that sends STARTTLS and then no ClientHello is dropped after the
  # accept-side handshake timeout, not held for the session's inactivity
  # timeout.
  test "a stalled starttls handshake is bounded by the handshake timeout" do
    client = plaintext_session(spec: { handshake_timeout: 0.5, timeout: 30, preauth_timeout: 30 })
    client.gets("\r\n")
    assert_match(/\Aa1 OK Begin TLS/, command(client, "a1", "STARTTLS"))
    started = monotonic
    assert closed_within?(client, 5), "the handshake must time out"
    assert_operator monotonic - started, :<, 4
  end

  # Audit 2026-12-22 M9: the bound is on the handshake as a whole. A
  # ClientHello sent a byte at a time, each byte inside the timeout,
  # used to reset a per-read timeout for as long as the peer liked.
  HELLO_START = [ 0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0xfc, 0x03, 0x03 ].pack("C*") + ("\0" * 64)

  test "a starttls handshake trickled inside the timeout is cut off at the handshake deadline" do
    client = plaintext_session(spec: { handshake_timeout: 0.6, timeout: 30, preauth_timeout: 30 })
    client.gets("\r\n")
    assert_match(/\Aa1 OK Begin TLS/, command(client, "a1", "STARTTLS"))
    started = monotonic
    closed_after = nil
    HELLO_START.each_byte do |byte|
      if client.wait_readable(0.2) && client.read_nonblock(1, exception: false).nil?
        closed_after = monotonic - started
        break
      end
      client.write(byte.chr)
    rescue Errno::ECONNRESET, Errno::EPIPE
      closed_after = monotonic - started
      break
    end

    assert closed_after, "the server never closed a handshake that trickled for #{(monotonic - started).round(1)}s"
    assert_operator closed_after, :<, 1.8
  end

  # ...and it is the smaller of the handshake allowance and what is left
  # of the time a stranger gets to log in at all.
  test "the starttls handshake is given no longer than the pre-auth deadline has left" do
    given = Queue.new
    original = MailOnRails::Netserv::Tls.method(:accept)
    MailOnRails::Netserv::Tls.define_singleton_method(:accept) do |raw, ctx, timeout: nil|
      given << timeout
      original.call(raw, ctx, timeout: timeout)
    end

    client = plaintext_session(spec: { handshake_timeout: 30, preauth_deadline: 20 })
    client.gets("\r\n")
    sleep 0.3
    assert_match(/\Aa1 OK Begin TLS/, command(client, "a1", "STARTTLS"))
    assert_operator given.pop, :<=, 19.7

    client = plaintext_session(spec: { handshake_timeout: 2, preauth_deadline: 20 })
    client.gets("\r\n")
    assert_match(/\Aa1 OK Begin TLS/, command(client, "a1", "STARTTLS"))
    assert_equal 2, given.pop
  ensure
    MailOnRails::Netserv::Tls.define_singleton_method(:accept, original)
  end

  # Before authentication only PREAUTH_TIMEOUT of silence is allowed; after
  # a login the configured session timeout applies.
  test "an unauthenticated session times out on the short pre-auth bound" do
    client = plaintext_session(spec: { preauth_timeout: 0.5, timeout: 30 })
    client.gets("\r\n")
    started = monotonic
    assert closed_within?(client, 5), "an idle pre-auth session must be closed"
    assert_operator monotonic - started, :<, 4
  end

  test "authentication switches to the configured session timeout" do
    client = plaintext_session(spec: { preauth_timeout: 0.5, timeout: 30 })
    client.gets("\r\n")
    command(client, "a1", "STARTTLS")
    tls = tls_connect(client)
    assert_match(/\Aa2 OK/, command(tls, "a2", "LOGIN #{EMAIL} #{PASSWORD}"))
    sleep 1.0
    assert_match(/\Aa3 OK/, command(tls, "a3", "NOOP"), "the pre-auth bound must no longer apply")
  end

  # The default: PREAUTH_TIMEOUT is well under the session default and is
  # what a fresh session runs with.
  test "the pre-auth timeout defaults below the session timeout" do
    session = MailOnRails::ImapServer::Session.new(nil, @store, { tls: :implicit }, nil)
    assert_equal MailOnRails::ImapServer::PREAUTH_TIMEOUT, session.send(:session_timeout)
    assert_operator MailOnRails::ImapServer::PREAUTH_TIMEOUT, :<=, 120
    session.instance_variable_set(:@account_id, 1)
    assert_equal 1800, session.send(:session_timeout)
    assert_equal MailOnRails::Netserv::Server::HANDSHAKE_TIMEOUT, session.send(:handshake_timeout)
  end

  # Same attack aimed at the state reset rather than at authentication: even
  # a pipelined SELECT must not leave a mailbox selected across the upgrade.
  test "state does not survive the starttls upgrade" do
    client = plaintext_session
    client.gets("\r\n")
    client.write("a1 STARTTLS\r\na2 SELECT INBOX\r\n")
    assert_match(/\Aa1 OK Begin TLS/, client.gets("\r\n"))

    tls = tls_connect(client)
    # FETCH requires a selected mailbox; nothing may be selected here.
    assert_match(/\Aa3 NO No mailbox selected/, command(tls, "a3", "FETCH 1 (UID)"))
  end
end
