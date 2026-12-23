# frozen_string_literal: true

require "test_helper"
require "logger"
require "stringio"
require "wire_harness"

# The Info items of the 22 Dec 2026 audit's IMAP review: shapes a
# logged-in client could send at will that ended in "BAD Internal error"
# and an ERROR line with a backtrace, plus the small protocol leftovers
# listed beside them.
class Info20261222Test < Minitest::Test
  include WireHarness

  def setup
    super
    @log = StringIO.new
    @store = MailOnRails::Imap::Store::Memory.new(logger: Logger.new(@log))
    @account_id = @store.add_account(email: EMAIL, password: PASSWORD)
    @store.append(@account_id, "INBOX", "From: a@x.test\r\nSubject: one\r\n\r\nbody\r\n", [], nil)
  end

  def session_spec = { tls: :implicit, trace: true, trace_capture: true }

  def selected
    c = connect
    command(c, "s0", "SELECT INBOX")
    c
  end

  def refute_internal_error(reply)
    refute_match(/Internal error/, reply)
    refute_match(/IMAP command error/, @log.string)
  end

  # -- internal-error shapes ---------------------------------------------------------

  test "an 8-bit LIST pattern is BAD, with a non-ASCII folder to compare it with" do
    @store.create_mailbox(@account_id, "Entw\u00fcrfe")
    c = connect

    c.write("a1 LIST \"\" {2+}\r\n\xff*\r\n".b)
    reply = read_until_tagged(c, "a1")

    assert_equal "a1 BAD LIST pattern must be 7-bit (modified UTF-7)\r\n", reply
    refute_internal_error(reply)
    assert_match(/Entw&APw-rfe/, command(c, "a2", 'LIST "" "*"'))
  end

  test "a parenthesis where LIST expects its pattern is BAD" do
    c = connect

    [ 'LIST "" (x)', "LIST (x) y", 'LSUB "" (', "LIST" ].each_with_index do |line, i|
      reply = command(c, "a#{i}", line)
      assert_match(/\Aa#{i} BAD /, reply, line)
      refute_internal_error(reply)
    end
  end

  test "SEARCH LARGER and SMALLER want a number" do
    c = selected

    [ "SEARCH LARGER (", "SEARCH SMALLER )", "SEARCH LARGER x", "UID SEARCH SMALLER -1", "SEARCH LARGER #{"9" * 30}" ].each_with_index do |line, i|
      reply = command(c, "a#{i}", line)
      assert_match(/\Aa#{i} BAD (LARGER|SMALLER) expects a number\r\n/, reply, line)
      refute_internal_error(reply)
    end
    assert_match(/^\* SEARCH 1\r\n/, command(c, "b1", "SEARCH LARGER 1 SMALLER 99999"))
  end

  test "STORE UNCHANGEDSINCE wants a mod-sequence" do
    c = selected

    [ "STORE 1 (UNCHANGEDSINCE () +FLAGS (\\Seen)", "STORE 1 (UNCHANGEDSINCE x) +FLAGS (\\Seen)",
      "STORE 1 (UNCHANGEDSINCE 5 6) +FLAGS (\\Seen)", "UID STORE 1 (UNCHANGEDSINCE" ].each_with_index do |line, i|
      reply = command(c, "a#{i}", line)
      assert_equal "a#{i} BAD UNCHANGEDSINCE expects a mod-sequence\r\n", reply, line
      refute_internal_error(reply)
    end
    assert_match(/FLAGS \(\)/, command(c, "b1", "FETCH 1 (FLAGS)"), "none of them stored anything")
  end

  test "out-of-range search dates and ages are refused or clamped, never a store error" do
    c = selected

    assert_match(/\Aa1 BAD Invalid date/, command(c, "a1", "SEARCH SINCE 1-Jan-99999"))
    assert_match(/\Aa2 BAD Invalid date/, command(c, "a2", "SEARCH SENTBEFORE 1-Jan-123456789"))
    assert_match(/^\* SEARCH\r\na3 OK/, command(c, "a3", "SEARCH OLDER 99999999999999999999"))
    assert_match(/^\* SEARCH 1\r\na4 OK/, command(c, "a4", "SEARCH YOUNGER 99999999999999999999"))
    refute_match(/store error|command error/, @log.string)
  end

  # -- CONDSTORE ---------------------------------------------------------------------------

  test "UNCHANGEDSINCE sees a change another session made since this one's snapshot" do
    a = selected
    seen_at = command(a, "a1", "FETCH 1 (MODSEQ)")[/MODSEQ \((\d+)\)/, 1].to_i
    b = selected
    assert_match(/^b1 OK/, command(b, "b1", "STORE 1 +FLAGS.SILENT (\\Flagged)"))

    reply = command(a, "a2", "STORE 1 (UNCHANGEDSINCE #{seen_at}) +FLAGS.SILENT (\\Deleted)")

    assert_equal "a2 OK [MODIFIED 1] Conditional STORE completed\r\n", reply
    assert_equal [ "\\Flagged" ], @store.select_mailbox(@account_id, "INBOX")[:messages].first[1]
    assert_match(/^a3 OK STORE completed/, command(a, "a3", "STORE 1 (UNCHANGEDSINCE #{highest_modseq}) +FLAGS.SILENT (\\Seen)"))
  end

  # -- APPEND dates -----------------------------------------------------------------------

  test "APPEND refuses a date IMAP cannot express" do
    c = connect

    [ "31-Dec-99999 00:00:00 +0000", "01-Jan-0000 00:00:00 +0000", "31-Dec-9999 23:59:59 -1200", "1-Jan-2024", "01-Jan-2024 00:00:00" ].each_with_index do |date, i|
      assert_equal "a#{i} BAD Invalid APPEND date-time\r\n", append(c, "a#{i}", "INBOX", "Subject: x\r\n\r\nb\r\n", date: date), date
    end
    assert_match(/^b1 OK/, append(c, "b1", "INBOX", "Subject: x\r\n\r\nb\r\n", date: " 1-Jan-2024 00:00:00 +0000"))
    assert_match(/^b2 OK/, append(c, "b2", "INBOX", "Subject: x\r\n\r\nb\r\n", date: "31-Dec-1969 23:59:59 +0000"))
    dates = command(c, "f", "STATUS INBOX (MESSAGES)")
    assert_match(/MESSAGES 3/, dates)
  end

  # -- TOOBIG tag ----------------------------------------------------------------------------

  test "a TOOBIG refusal echoes the tag as printable ASCII" do
    c = connect
    c.write("t\x01\x1b[2Jag APPEND INBOX {99999999999}\r\n".b)
    assert_equal "t??[2Jag NO [TOOBIG] literal too large\r\n", c.gets("\r\n")

    fresh = connect(login: false)
    fresh.write("p\x07\xffq LOGIN {99999999+}\r\n".b)
    assert_equal "p??q NO [TOOBIG] literal too large before authentication\r\n", fresh.gets("\r\n")
  end

  # -- a credential sent after a refused AUTHENTICATE ---------------------------------

  test "base64 sent after a refused AUTHENTICATE is kept out of the trace and the transcript" do
    secret = [ "sekret-12-and-more" ].pack("m0")
    c = connect(login: false)
    assert_match(/\Aa1 NO Unsupported/, command(c, "a1", "AUTHENTICATE LOGIN"))
    c.write("#{secret}\r\n")
    c.gets("\r\n")
    assert_match(/\Aa2 OK/, command(c, "a2", "NOOP"))
    c.write("a3 LOGOUT\r\n")
    c.read
    @sessions.each { |t| t.join(5) }

    transcript = @session_objects.last.send(:honeypot_transcript).to_s
    refute_includes @log.string, secret
    refute_includes transcript, secret
    assert_includes @log.string, "[redacted: base64 after a refused AUTHENTICATE]"
    assert_includes transcript, "a2 NOOP", "only that one line is redacted"
  end

  test "an ordinary command after a refused AUTHENTICATE is logged as it was" do
    c = connect(login: false)
    command(c, "a1", "AUTHENTICATE LOGIN")
    command(c, "a2", "CAPABILITY")
    c.write("QUJD\r\n") # base64-shaped, but not directly after a refusal
    c.gets("\r\n")

    assert_includes @log.string, "<= a2 CAPABILITY"
    assert_includes @log.string, "<= QUJD"
  end

  # -- literals on commands that take none -----------------------------------------------

  # Reads what the session reads: the bytes a discarded literal takes
  # never become one string.
  class RecordingReader < MailOnRails::Netserv::BoundedReader
    class << self
      attr_accessor :largest_read
    end

    def read(size)
      chunk = super
      self.class.largest_read = [ self.class.largest_read.to_i, chunk.to_s.bytesize ].max
      chunk
    end
  end

  test "a literal on a command with no string in its grammar is refused without being held" do
    c = connect
    payload = "x" * (2 * 1024 * 1024)
    session = @session_objects.last
    RecordingReader.largest_read = 0
    session.instance_variable_set(:@reader, RecordingReader.new(session.instance_variable_get(:@socket)))

    c.write("a1 NOOP {#{payload.bytesize}+}\r\n#{payload}\r\n")
    assert_equal "a1 BAD Command takes no literal\r\n", read_until_tagged(c, "a1")
    assert_operator RecordingReader.largest_read, :<=, 65_536, "drained in pieces, never read whole"
    assert_match(/\Aa2 OK NOOP/, command(c, "a2", "NOOP"), "the stream is still framed")

    c.write("a3 CHECK {5}\r\n")
    assert_equal "a3 BAD Command takes no literal\r\n", c.gets("\r\n"), "a synchronizing literal gets no continuation"
    [ "CAPABILITY", "LOGOUT", "IDLE", "CLOSE", "UNSELECT", "UID EXPUNGE", "NAMESPACE" ].each_with_index do |name, i|
      c.write("b#{i} #{name} {3+}\r\nabc\r\n")
      assert_equal "b#{i} BAD Command takes no literal\r\n", read_until_tagged(c, "b#{i}"), name
    end
    assert_match(/^c1 OK/, append(c, "c1", "INBOX", "Subject: x\r\n\r\nb\r\n"), "commands with strings still take them")
    command(c, "s1", "SELECT INBOX")
    c.write("c2 SEARCH SUBJECT {3+}\r\none\r\n")
    assert_match(/^\* SEARCH 1\r\n/, read_until_tagged(c, "c2"))
  end
end
