# frozen_string_literal: true

require "test_helper"
require "wire_harness"

# Audit 2026-12-22 M13, session side. Every distinct key the store answers
# is a database query of its own; a command could hold 128 of them, and
# one BODY key over a text-heavy mailbox was seconds of PostgreSQL. A
# command now holds at most MAX_SEARCH_STORE_KEYS different ones, and a
# query the store cancelled for running too long fails the command with
# NO [LIMIT] instead of reading as "nothing matched".
class M13SearchStoreKeysTest < Minitest::Test
  include WireHarness

  Server = MailOnRails::ImapServer

  # Counts the pushdown queries it is asked, and can be told to answer
  # the way the Active Record store does for a cancelled query.
  class CountingStore < MailOnRails::Imap::Store::Memory
    attr_reader :queries
    attr_accessor :too_slow

    def initialize(*)
      super
      @queries = 0
    end

    %i[search_meta search_header search_text].each do |name|
      define_method(name) do |*args|
        @queries += 1
        next { error: "search took too long", code: :limit } if too_slow

        super(*args)
      end
    end
  end

  def setup
    super
    @store = CountingStore.new
    @account_id = @store.add_account(email: EMAIL, password: PASSWORD)
    3.times { |i| @store.append(@account_id, "INBOX", "From: a#{i}@x.test\r\nSubject: s#{i}\r\n\r\nword#{i} common\r\n", [], nil) }
    @client = connect
    command(@client, "s0", "SELECT INBOX")
  end

  def body_keys(count) = (1..count).map { |i| "OR BODY common BODY distinct#{i}" }.join(" ")

  test "sixteen different store-answered keys are served" do
    keys = (1..Server::MAX_SEARCH_STORE_KEYS - 1).map { |i| "OR BODY distinct#{i} BODY common" }.join(" ")

    assert_match(/^\* SEARCH 1 2 3\r\na1 OK/, command(@client, "a1", "SEARCH #{keys}"))
    assert_equal Server::MAX_SEARCH_STORE_KEYS, @store.queries
  end

  test "a seventeenth is refused before the store is asked anything" do
    assert_equal "a1 NO [LIMIT] Too many search keys\r\n", command(@client, "a1", "SEARCH #{body_keys(16)}")
    assert_equal "a2 NO [LIMIT] Too many search keys\r\n", command(@client, "a2", "UID SEARCH #{body_keys(16)}")
    assert_equal "a3 NO [LIMIT] Too many search keys\r\n", command(@client, "a3", "SORT (ARRIVAL) UTF-8 #{body_keys(16)}")
    assert_equal "a4 NO [LIMIT] Too many search keys\r\n", command(@client, "a4", "THREAD REFERENCES UTF-8 #{body_keys(16)}")
    assert_equal 0, @store.queries
    assert_match(/^a5 OK/, command(@client, "a5", "NOOP"), "the session goes on")
  end

  test "every kind of store-answered key counts" do
    kinds = [ "TEXT t", "BODY b", "FROM f", "TO t", "SUBJECT s", "LARGER 1", "SMALLER 9999", "SINCE 1-Jan-2020",
              "BEFORE 1-Jan-2040", "ON 1-Jan-2021", "OLDER 1", "YOUNGER 99999999", "SAVEDSINCE 1-Jan-2020",
              "EMAILID E1", "THREADID T1", "HEADER SUBJECT x" ]

    assert_match(/^a1 OK/, command(@client, "a1", "SEARCH #{kinds.map { |k| "NOT #{k}" }.join(" ")}"))
    assert_equal "a2 NO [LIMIT] Too many search keys\r\n", command(@client, "a2", "SEARCH #{kinds.join(" ")} TEXT one-more")
  end

  test "a repeated key counts once, and keys answered from the snapshot or the raw message not at all" do
    repeated = ([ "BODY common" ] * 60).join(" ")
    free = "SEEN UNSEEN 1:3 UID 1:3 NOT DELETED HEADER X-Nothing zz CC nobody"

    assert_match(/^a1 OK/, command(@client, "a1", "SEARCH #{repeated} OR #{free} ALL"))
    assert_equal 1, @store.queries
  end

  test "a search the store cancelled for taking too long is NO [LIMIT], not an empty result" do
    @store.too_slow = true

    assert_equal "a1 NO [LIMIT] Search took too long, narrow the criteria\r\n", command(@client, "a1", "SEARCH BODY common")
    assert_equal "a2 NO [LIMIT] Search took too long, narrow the criteria\r\n", command(@client, "a2", "SORT (ARRIVAL) UTF-8 LARGER 1")
    @store.too_slow = false
    assert_match(/^\* SEARCH 1 2 3\r\na3 OK/, command(@client, "a3", "SEARCH BODY common"))
  end
end
