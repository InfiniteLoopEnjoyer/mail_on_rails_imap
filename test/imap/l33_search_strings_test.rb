# frozen_string_literal: true

require "test_helper"
require "wire_harness"

# Audit 2026-12-22 L33: a SEARCH string may arrive as a literal of any
# bytes and almost any size. A megabyte of it reached the database's
# query parser, whose error message - the whole string, line breaks
# included - went to the log. Strings are now short, and one a store
# column cannot hold (a NUL, bytes that are not UTF-8) matches nothing
# without the store being asked.
class L33SearchStringsTest < Minitest::Test
  include WireHarness

  Server = MailOnRails::ImapServer

  class CountingStore < MailOnRails::Imap::Store::Memory
    attr_reader :queries

    def initialize(*)
      super
      @queries = []
    end

    %i[search_meta search_header search_text].each do |name|
      define_method(name) do |*args|
        @queries << [ name, *args.drop(1) ]
        super(*args)
      end
    end
  end

  def setup
    super
    @store = CountingStore.new
    @account_id = @store.add_account(email: EMAIL, password: PASSWORD)
    @store.append(@account_id, "INBOX", "From: a@x.test\r\nSubject: caf\u00e9 one\r\n\r\nbody text\r\n", [], nil)
    @client = connect
    command(@client, "s0", "SELECT INBOX")
  end

  def literal_command(tag, head, literal, tail = "")
    @client.write("#{tag} #{head} {#{literal.bytesize}+}\r\n".b + literal.b + "#{tail}\r\n".b)
    read_until_tagged(@client, tag)
  end

  test "a search string over a kilobyte is BAD on every key that takes one" do
    long = "x" * (Server::MAX_SEARCH_STRING_BYTES + 1)

    [ "TEXT", "BODY", "FROM", "TO", "CC", "BCC", "SUBJECT", "KEYWORD", "UNKEYWORD", "EMAILID", "THREADID",
      "HEADER X-Any", "HEADER" ].each_with_index do |key, i|
      assert_equal "a#{i} BAD Search string too long\r\n", literal_command("a#{i}", "SEARCH #{key}", long, key == "HEADER" ? " v" : ""), key
    end
    assert_equal "b1 BAD Search string too long\r\n", literal_command("b1", "UID SEARCH TEXT", "y" * 2000)
    assert_equal "b2 BAD Search string too long\r\n", literal_command("b2", "SORT (ARRIVAL) UTF-8 TEXT", long)
    assert_equal "b3 BAD Search string too long\r\n", literal_command("b3", "THREAD REFERENCES UTF-8 SUBJECT", long)
    assert_empty @store.queries
  end

  test "a string of exactly a kilobyte is searched" do
    assert_match(/^\* SEARCH\r\na1 OK/, literal_command("a1", "SEARCH TEXT", "x" * Server::MAX_SEARCH_STRING_BYTES))
    assert_equal 1, @store.queries.length
  end

  test "a value with a NUL or invalid UTF-8 matches nothing and never reaches the store" do
    [ "bo\0dy", "caf\xff", "x\xc3" ].each_with_index do |value, i|
      [ "TEXT", "BODY", "FROM", "SUBJECT", "EMAILID", "THREADID", "HEADER Subject" ].each_with_index do |key, j|
        assert_match(/\A\* SEARCH\r\nt#{i}#{j} OK/, literal_command("t#{i}#{j}", "SEARCH #{key}", value), "#{key} #{value.inspect}")
      end
      assert_match(/\A\* SEARCH 1\r\nn#{i} OK/, literal_command("n#{i}", "SEARCH NOT TEXT", value))
    end
    assert_empty @store.queries
  end

  # Keys the session answers from the raw message compare bytes; a lone
  # 8-bit byte against a UTF-8 message used to be an internal error.
  test "a byte that is not text is still matched as a byte on the raw path" do
    assert_match(/\A\* SEARCH 1\r\na1 OK/, literal_command("a1", "SEARCH TEXT", "\xc3"))
    assert_match(/\A\* SEARCH\r\na2 OK/, literal_command("a2", "SEARCH CC", "\xc3"))
    assert_empty @store.queries
  end

  test "a non-ASCII search reaches the store as UTF-8" do
    assert_match(/^\* SEARCH 1\r\na1 OK/, literal_command("a1", "SEARCH SUBJECT", "caf\u00e9"))

    assert_equal 1, @store.queries.length
    value = @store.queries.first.last
    assert_equal [ Encoding::UTF_8, true ], [ value.encoding, value.valid_encoding? ]
  end
end
