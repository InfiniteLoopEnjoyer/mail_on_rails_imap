# frozen_string_literal: true

require_relative "scram_session_test"

# A SCRAM exchange is adjudicated here, not in the store, so the store's
# count-before-the-verdict (a reservation, Store::Base#scram_credentials
# with reserve: true) only works if the session plays its part: ask for
# the reservation, hand it back when the proof verifies, report it as
# already counted when the proof does not, and leave it standing when the
# client walks away. Without that, parallel exchanges all pass the
# throttle check before any failure lands.
class ScramReservationTest < ScramSessionTest
  # Drop the inherited cases: this file adds its own on the same helpers.
  ScramSessionTest.instance_methods(false).grep(/\Atest_/).each { |name| undef_method(name) }

  # The memory store plus the optional reservation methods, recording
  # how the session used them.
  class ReservingStore < MailOnRails::Imap::Store::Memory
    attr_reader :calls

    def initialize(...)
      super
      @calls = []
    end

    def scram_credentials(email, ip: nil, reserve: false)
      @calls << [ :lookup, reserve ]
      material = super(email, ip: ip)
      reserve ? material.merge(reservation: [ :hold, email ]) : material
    end

    def record_auth_failure(email, ip: nil, source: nil, reservation: nil)
      @calls << [ :failure, reservation ]
      {}
    end

    def record_auth_success(email, reservation: nil)
      @calls << [ :success, email, reservation ]
      {}
    end
  end

  def setup
    super
    @store = ReservingStore.new
    @account_id = @store.add_account(email: EMAIL, password: PASSWORD)
  end

  test "a verified proof gives the reservation back" do
    assert_match(/^a1 OK /, authenticate(session, "a1"))

    assert_equal [ [ :lookup, true ], [ :success, EMAIL, [ :hold, EMAIL ] ] ], @store.calls
  end

  test "a bad proof is reported with its reservation, so the store does not count it twice" do
    assert_match(/^a1 NO /, authenticate(session, "a1", password: "wrong-password"))

    assert_equal [ [ :lookup, true ], [ :failure, [ :hold, EMAIL ] ] ], @store.calls
  end

  test "an undecodable client-final is reported with its reservation" do
    client = session
    server_first, = begin_exchange(client, "a1")
    assert server_first
    client.write("!!!not-base64!!!\r\n")
    assert_match(/\Aa1 BAD Invalid base64/, read_until_tagged(client, "a1"))

    assert_equal [ [ :lookup, true ], [ :failure, [ :hold, EMAIL ] ] ], @store.calls
  end

  # Audit 2026-12-22 M7: an exchange that got its challenge and no
  # verdict used to be nobody's failure - counted against the account,
  # never logged, never banned. Each way of walking away now reports it,
  # once, with the reservation the lookup took.
  test "an exchange cancelled after the challenge is reported as a failure, once" do
    client = session
    server_first, = begin_exchange(client, "a1")
    assert server_first
    client.write("*\r\n")
    assert_match(/\Aa1 BAD Authentication cancelled/, read_until_tagged(client, "a1"))
    assert_match(/^a2 OK/, command(client, "a2", "LOGOUT"))
    client.close
    @cleanup.each(&:call).clear

    assert_equal [ [ :lookup, true ], [ :failure, [ :hold, EMAIL ] ] ], @store.calls
  end

  test "a connection dropped after the challenge is reported as a failure at teardown" do
    client = session
    server_first, = begin_exchange(client, "a1")
    assert server_first
    client.close
    @cleanup.each(&:call).clear

    assert_equal [ [ :lookup, true ], [ :failure, [ :hold, EMAIL ] ] ], @store.calls
  end

  test "an exchange left open until the read timeout is reported as a failure" do
    client = session(spec: { preauth_timeout: 0.2 })
    server_first, = begin_exchange(client, "a1")
    assert server_first
    assert_nil client.gets("\r\n"), "the server hangs up at its timeout"
    @cleanup.each(&:call).clear

    assert_equal [ [ :lookup, true ], [ :failure, [ :hold, EMAIL ] ] ], @store.calls
  end

  test "a client-final without a proof is reported with its reservation" do
    client = session
    server_first, = begin_exchange(client, "a1")
    assert server_first
    client.write("#{b64("c=biws,r=whatever")}\r\n")
    assert_match(/\Aa1 NO \[AUTHENTICATIONFAILED\]/, read_until_tagged(client, "a1"))
    client.close
    @cleanup.each(&:call).clear

    assert_equal [ [ :lookup, true ], [ :failure, [ :hold, EMAIL ] ] ], @store.calls
  end

  test "an abandoned exchange counts toward the accept-side lockout like a wrong proof" do
    failures = 0
    client = session(on_auth_failure: -> { failures += 1 })
    server_first, = begin_exchange(client, "a1")
    assert server_first
    client.write("*\r\n")
    read_until_tagged(client, "a1")
    server_first, = begin_exchange(client, "a2")
    assert server_first
    client.close
    @cleanup.each(&:call).clear

    assert_equal 2, failures
    assert_equal 2, @store.calls.count { |call| call.first == :failure }
  end

  test "an exchange that never reached its challenge has nothing to report" do
    client = session
    client.write("a1 AUTHENTICATE SCRAM-SHA-256\r\n")
    assert_equal "+ \r\n", client.gets("\r\n")
    client.write("*\r\n")
    read_until_tagged(client, "a1")
    client.close
    @cleanup.each(&:call).clear

    assert_empty @store.calls
  end

  # A store without reservations (the memory store) still learns of it.
  test "an abandoned exchange is a counted failure for a store without reservations" do
    recorded = []
    @store = MailOnRails::Imap::Store::Memory.new
    @store.define_singleton_method(:record_auth_failure) { |email, **options| recorded << [ email, options ]; {} }
    @account_id = @store.add_account(email: EMAIL, password: PASSWORD)
    client = session
    server_first, = begin_exchange(client, "a1")
    assert server_first
    client.close
    @cleanup.each(&:call).clear

    assert_equal [ EMAIL ], recorded.map(&:first)
    refute recorded.first.last.key?(:reservation)
  end

  test "a store without record_auth_success is asked the old way" do
    @store = MailOnRails::Imap::Store::Memory.new
    @account_id = @store.add_account(email: EMAIL, password: PASSWORD)

    assert_match(/^a1 OK /, authenticate(session, "a1"))
  end
end
