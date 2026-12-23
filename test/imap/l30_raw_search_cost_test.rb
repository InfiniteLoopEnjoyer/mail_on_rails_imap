# frozen_string_literal: true

require "test_helper"
require "wire_harness"

# Audit 2026-12-22 L30: keys the store cannot answer (HEADER <field>,
# CC/BCC, SENT*, punctuation-only TEXT/BODY) are evaluated against the
# raw message, and each key used to split and parse it again for itself:
# 64 HEADER keys over four header-heavy messages took 25 s. A message is
# now parsed once per command however many keys read it, a command holds
# at most MAX_SEARCH_RAW_KEYS different such keys, and the whole pass has
# a wall-clock deadline.
class L30RawSearchCostTest < Minitest::Test
  include WireHarness

  Server = MailOnRails::ImapServer
  Mime = MailOnRails::Imap::Mime

  def setup
    super
    3.times do |i|
      @store.append(@account_id, "INBOX", "Date: Mon, #{i + 1} Jan 2024 10:00:00 +0000\r\nFrom: a@x.test\r\nCc: c#{i}@x.test\r\n" \
                                          "X-Q: value#{i}\r\nSubject: s#{i}\r\n\r\nbody... #{i}?\r\n", [], nil)
    end
    @client = connect
    command(@client, "s0", "SELECT INBOX")
  end

  # Counts calls to a Mime function while the block runs.
  def calls_to(name)
    count = 0
    original = Mime.method(name)
    Mime.define_singleton_method(name) do |*args|
      count += 1
      original.call(*args)
    end
    yield
    count
  ensure
    Mime.define_singleton_method(name, original)
  end

  def with_constant(name, value)
    old = Server.const_get(name)
    Server.send(:remove_const, name)
    Server.const_set(name, value)
    yield
  ensure
    Server.send(:remove_const, name)
    Server.const_set(name, old)
  end

  test "sixty-four HEADER keys parse each of three messages once" do
    keys = (1..64).map { |n| %(NOT HEADER X-Q#{n} "zz") }.join(" ")
    reply = nil

    parses = with_constant(:MAX_SEARCH_RAW_KEYS, 64) do
      calls_to(:parse_headers) { reply = command(@client, "a1", "SEARCH #{keys}") }
    end

    assert_match(/^\* SEARCH 1 2 3\r\na1 OK/, reply)
    assert_equal 3, parses
  end

  test "header, date and substring keys of one command share the parse" do
    keys = %(CC c1 HEADER X-Q value SENTSINCE 1-Jan-2024 SENTBEFORE 9-Jan-2024 NOT BCC nobody BODY "..." TEXT "?" NOT TEXT "!!")
    reply = nil

    splits = calls_to(:split_header) do
      parses = calls_to(:parse_headers) { reply = command(@client, "a1", "SEARCH #{keys}") }
      assert_equal 3, parses
    end

    assert_match(/^\* SEARCH 2\r\na1 OK/, reply)
    assert_equal 3, splits
  end

  test "sixteen different raw-level keys run, a seventeenth is refused" do
    keys = ->(count) { (1..count).map { |n| %(NOT HEADER X-Q#{n} "zz") }.join(" ") }

    assert_match(/^\* SEARCH 1 2 3\r\na1 OK/, command(@client, "a1", "SEARCH #{keys.call(Server::MAX_SEARCH_RAW_KEYS)}"))
    assert_equal "a2 NO [LIMIT] Too many search keys\r\n", command(@client, "a2", "SEARCH #{keys.call(Server::MAX_SEARCH_RAW_KEYS + 1)}")
    assert_equal "a3 NO [LIMIT] Too many search keys\r\n",
                 command(@client, "a3", "UID SORT (ARRIVAL) UTF-8 #{keys.call(Server::MAX_SEARCH_RAW_KEYS + 1)}")
    assert_equal "a4 NO [LIMIT] Too many search keys\r\n",
                 command(@client, "a4", "THREAD ORDEREDSUBJECT UTF-8 #{keys.call(Server::MAX_SEARCH_RAW_KEYS + 1)}")
  end

  test "a repeated raw-level key counts once" do
    repeated = ([ %(HEADER X-Q value1), "SENTON 2-Jan-2024", "CC c1" ] * 20).join(" ")

    assert_match(/^\* SEARCH 2\r\na1 OK/, command(@client, "a1", "SEARCH #{repeated}"))
  end

  # A store slow enough that three messages outlast the deadline.
  test "a search past its deadline is NO [LIMIT], and the session goes on" do
    @store.define_singleton_method(:fetch) do |mailbox_id, uids, with_raw|
      sleep 0.15 if with_raw
      super(mailbox_id, uids, with_raw)
    end

    with_constant(:MAX_SEARCH_SECONDS, 0.05) do
      assert_equal "a1 NO [LIMIT] Search took too long, narrow the criteria\r\n", command(@client, "a1", "SEARCH CC c1")
      assert_equal "a2 NO [LIMIT] Search took too long, narrow the criteria\r\n", command(@client, "a2", "SORT (SUBJECT) UTF-8 ALL")
      assert_equal "a3 NO [LIMIT] Search took too long, narrow the criteria\r\n", command(@client, "a3", "THREAD REFERENCES UTF-8 ALL")
    end
    assert_match(/^\* SEARCH 2\r\na4 OK/, command(@client, "a4", "SEARCH CC c1"))
  end
end
