# frozen_string_literal: true

require_relative "test_helper"

# Audit 2026-12-22 M13, store side: a search query is bounded in time, a
# BODY search no longer rebuilds a tsvector per candidate, and one
# account's sessions cannot hold more than ACCOUNT_STORE_CALLS of the
# process's database connections between them.
class M13SearchBoundsTest < MailOnRails::Testing::Database::TestCase
  Backend = MailOnRails::Store::ImapBackend

  def backend = @backend ||= Backend.new

  def account
    @account ||= MailOnRails::EmailAccount.create!(email: "bob@example.test", password: "a-long-test-password")
  end

  def inbox_id = @inbox_id ||= backend.select_mailbox(account.id, "INBOX")[:mailbox_id]

  def deliver(subject:, body:)
    MailOnRails::EmailMessage.deliver_raw(account.inbox, "From: a@example.org\r\nSubject: #{subject}\r\n\r\n#{body}\r\n").uid
  end

  def postgresql? = MailOnRails::AdapterSupport.postgresql?

  def with_constant(name, value)
    old = Backend.const_get(name)
    Backend.send(:remove_const, name)
    Backend.const_set(name, value)
    yield
  ensure
    Backend.send(:remove_const, name)
    Backend.const_set(name, old)
  end

  # A statement that runs for seconds unless something stops it.
  def slow_statement(connection)
    if postgresql?
      connection.select_value("SELECT pg_sleep(5)")
    else
      connection.select_value("WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 200000000) SELECT count(*) FROM c")
    end
  end

  # -- (a) the statement timeout ---------------------------------------------------

  test "a search query past the statement timeout is cancelled and reported as :limit" do
    skip "no statement timer on this adapter" unless postgresql? || MailOnRails::Record.connection_db_config.adapter.match?(/sqlite/i)
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)

    result = with_constant(:SEARCH_STATEMENT_TIMEOUT_MS, 150) do
      backend.send(:search, inbox_id) { |_messages| MailOnRails::EmailMessage.with_connection { |c| slow_statement(c) } }
    end

    assert_equal({ error: "search took too long", code: :limit }, result)
    assert_operator Process.clock_gettime(Process::CLOCK_MONOTONIC) - started, :<, 3
  end

  test "the connection is usable afterwards and carries no timeout on" do
    skip "no statement timer on this adapter" unless postgresql? || MailOnRails::Record.connection_db_config.adapter.match?(/sqlite/i)
    uid = deliver(subject: "one", body: "needle")
    with_constant(:SEARCH_STATEMENT_TIMEOUT_MS, 150) do
      backend.send(:search, inbox_id) { |_messages| MailOnRails::EmailMessage.with_connection { |c| slow_statement(c) } }
    end

    assert_equal [ uid ], backend.search_text(inbox_id, "needle", "body")[:uids]
    assert_equal [ uid ], backend.fetch(inbox_id, [ uid ], false)[:messages].map { |m| m[:uid] }
    if postgresql?
      assert_equal "0", MailOnRails::EmailMessage.with_connection { |c| c.select_value("SHOW statement_timeout") }
    end
  end

  test "a store fault inside a search is still an internal error, not a limit" do
    result = backend.send(:search, inbox_id) { |_messages| raise ActiveRecord::StatementInvalid, "syntax error" }

    assert_equal :internal, result[:code]
  end

  test "all three search calls run inside the bound" do
    bounded = []
    backend.define_singleton_method(:within_search_time) { |connection, &block| bounded << true; super(connection, &block) }
    deliver(subject: "one", body: "needle")

    backend.search_text(inbox_id, "needle", "text")
    backend.search_header(inbox_id, "subject", "one")
    backend.search_meta(inbox_id, "size", (1..))

    assert_equal 3, bounded.length
  end

  # -- (c) BODY without a tsvector per candidate ---------------------------------------

  test "a BODY search matches the body text only, case-insensitively, every word required" do
    header_only = deliver(subject: "Budget numbers", body: "nothing to see")
    in_body = deliver(subject: "hello", body: "The BUDGET, with its numbers.")
    one_word = deliver(subject: "hello", body: "a budget alone")

    assert_equal [ in_body ], backend.search_text(inbox_id, "budget numbers", "body")[:uids]
    assert_equal [ in_body, one_word ], backend.search_text(inbox_id, "Budget", "body")[:uids]
    assert_equal [ header_only, in_body ], backend.search_text(inbox_id, "budget numbers", "text")[:uids]
  end

  # What a user sees past the cap: the newest BODY_RECHECK_MAX candidates
  # are exact; older ones are reported on the index's word (TEXT
  # semantics). Nothing that matches is left out.
  test "past the re-check cap older candidates are reported unchecked, and no match is lost" do
    skip "the candidate re-check is the PostgreSQL path" unless postgresql?
    old_header_only = deliver(subject: "invoice", body: "nothing")
    old_match = deliver(subject: "s", body: "an invoice inside")
    new_header_only = deliver(subject: "invoice", body: "nothing")
    new_match = deliver(subject: "s", body: "the invoice again")

    capped = with_constant(:BODY_RECHECK_MAX, 2) { backend.search_text(inbox_id, "invoice", "body")[:uids] }

    assert_equal [ old_header_only, old_match, new_match ], capped
    refute_includes capped, new_header_only
    assert_equal [ old_match, new_match ], backend.search_text(inbox_id, "invoice", "body")[:uids]
  end

  # 150 messages at the body_text cap, a word in every one of them: the
  # per-candidate tsvector took 1.4 s here (10 ms a message).
  test "a BODY search for a common word over text-heavy mail stays fast" do
    skip "the candidate re-check is the PostgreSQL path" unless postgresql?
    filler = ([ "lorem ipsum dolor sit amet" ] * 4_000).join(" ")
    150.times { |i| deliver(subject: "m#{i}", body: "#{filler} common#{i % 3}") }
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)

    uids = backend.search_text(inbox_id, "lorem", "body")[:uids]

    assert_equal 150, uids.length
    assert_operator Process.clock_gettime(Process::CLOCK_MONOTONIC) - started, :<, 0.7
  end

  # -- (d) per-account slots -------------------------------------------------------------

  # A backend whose store calls park inside db until released, counting
  # how many are in there at once.
  class ParkedBackend < Backend
    attr_reader :inside, :peak

    def initialize
      super
      @gate = Queue.new
      @counter = Mutex.new
      @inside = 0
      @peak = 0
    end

    def release(count) = count.times { @gate << true }

    private

    def db
      @counter.synchronize { @peak = [ @peak, @inside += 1 ].max }
      @gate.pop
      super
    ensure
      @counter.synchronize { @inside -= 1 }
    end
  end

  def wait_until(seconds = 5)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + seconds
    sleep 0.01 until yield || Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
    assert yield, "timed out waiting"
  end

  test "one account holds at most ACCOUNT_STORE_CALLS store calls at once, by id or by mailbox" do
    mailbox_id = inbox_id
    account_id = account.id
    parked = ParkedBackend.new
    calls = 10.times.map do |i|
      Thread.new { i.even? ? parked.quota(account_id) : parked.fetch(mailbox_id, [ 1 ], false) }
    end
    wait_until { parked.inside == Backend::ACCOUNT_STORE_CALLS }
    sleep 0.1

    assert_equal Backend::ACCOUNT_STORE_CALLS, parked.inside, "the rest wait outside db, holding no connection"
    parked.release(10)
    calls.each { |t| t.join(5) }
    assert_equal Backend::ACCOUNT_STORE_CALLS, parked.peak
    assert_equal 0, Backend::ACCOUNT_SLOTS.held([ :account, account.id ])
  end

  test "an account with every slot taken does not delay another account or a login" do
    other = MailOnRails::EmailAccount.create!(email: "other@example.test", password: "a-long-test-password")
    account_id = account.id
    parked = ParkedBackend.new
    busy = 6.times.map { Thread.new { parked.quota(account_id) } }
    wait_until { parked.inside == Backend::ACCOUNT_STORE_CALLS }

    theirs = Thread.new { parked.quota(other.id) }
    wait_until { parked.inside == Backend::ACCOUNT_STORE_CALLS + 1 }
    # Logins go through Store::Base#authenticate, which takes no slot.
    assert_equal other.id, Backend.new.authenticate("other@example.test", "a-long-test-password")[:account_id]

    parked.release(7)
    (busy + [ theirs ]).each { |t| t.join(5) }
  end

  test "a slot is given back when the store call raises" do
    slots = MailOnRails::Store::AccountSlots.new(1)

    assert_raises(RuntimeError) { slots.hold(:k) { raise "boom" } }
    assert_equal 0, slots.held(:k)
    assert_equal :ran, slots.hold(:k) { :ran }
  end
end
