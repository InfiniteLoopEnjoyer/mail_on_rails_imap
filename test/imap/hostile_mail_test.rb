# frozen_string_literal: true

require "test_helper"
require "logger"
require "stringio"
require "wire_harness"
require "strict_client"

# Mail is the sender's to write, and SORT, THREAD and SEARCH read its
# headers for every message in the mailbox (audit 2026-11-17).
#
# L17: a Date header with an out-of-range field makes Time.parse and
# Date.parse raise RangeError, which the rescues did not name - one such
# message broke SORT (DATE), THREAD and SEARCH SENT* for its mailbox.
# L16: THREAD=REFERENCES was quadratic in the depth of the tree the
# References chains build - 1000 small messages, 34 s.
#
# Audit 2026-12-22 M12: and FETCH renders its headers into structures a
# client parses. Every FETCH of hostile mail in this file is read back
# with net-imap's strict ResponseParser (StrictClient).
class HostileMailTest < Minitest::Test
  include WireHarness
  include StrictClient

  Server = MailOnRails::ImapServer

  HOSTILE_DATES = [
    "2020-99999999999999999999-01 99999999999999999999:00:00",
    "1 Jan 2020 99999999999999999999:00:00",
    "1 Jan 2020 00:00:99999999999999999999",
    "2020-99999999999999999999-01"
  ].freeze

  def msg(id:, date:, subject: "s", refs: nil)
    lines = [ "Date: #{date}", "From: a@x.test", "Subject: #{subject}", "Message-Id: <#{id}>" ]
    lines << "References: #{refs.map { |r| "<#{r}>" }.join(" ")}" if refs
    "#{lines.join("\r\n")}\r\n\r\nbody\r\n"
  end

  def selected
    c = connect
    command(c, "s0", "SELECT INBOX")
    c
  end

  def seconds
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    yield
    Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
  end

  # -- L17 -----------------------------------------------------------------------

  test "a hostile Date header falls back to INTERNALDATE instead of failing the mailbox" do
    day = 86_400
    @store.append(@account_id, "INBOX", msg(id: "new@x", date: "Wed, 3 Jan 2024 10:00:00 +0000"), [], 1_704_275_000)
    HOSTILE_DATES.each_with_index do |date, i|
      # INTERNALDATE 2 Jan 2024: between the two honest messages.
      @store.append(@account_id, "INBOX", msg(id: "bad#{i}@x", date: date, subject: "bad#{i}"), [], 1_704_189_000 + i)
    end
    @store.append(@account_id, "INBOX", msg(id: "old@x", date: "Mon, 1 Jan 2024 10:00:00 +0000"), [], 1_704_275_000 + day)
    c = selected

    assert_match(/^\* SORT 6 2 3 4 5 1\r\n/, command(c, "a1", "SORT (DATE) UTF-8 ALL"))
    assert_match(/^a2 OK THREAD/, command(c, "a2", "THREAD REFERENCES UTF-8 ALL"))
    assert_match(/^a3 OK THREAD/, command(c, "a3", "THREAD ORDEREDSUBJECT UTF-8 ALL"))
    # SENT* keys compare the date as far as it can be read: messages 3
    # and 4 still say "1 Jan 2020" (only their time is out of range);
    # 2 and 5 have no readable date and match no SENT* key.
    assert_match(/^\* SEARCH 1 3 4 6\r\n/, command(c, "a4", "SEARCH SENTSINCE 1-Jan-2020"))
    assert_match(/^\* SEARCH 3 4 6\r\n/, command(c, "a5", "SEARCH SENTBEFORE 2-Jan-2024"))
    assert_match(/^\* SEARCH 1\r\n/, command(c, "a6", "SEARCH SENTON 3-Jan-2024"))
    assert_equal 6, strict_fetch(c, "a7", "FETCH 1:* (FLAGS INTERNALDATE RFC822.SIZE ENVELOPE BODYSTRUCTURE)").length
  end

  # -- M12 -----------------------------------------------------------------------

  def deliver(headers, body = "hi\r\n")
    @store.append(@account_id, "INBOX", "From: a@x.test\r\nSubject: s\r\n#{headers}\r\n#{body}", [], nil)
  end

  # "()" is not a body-fld-lang: net-imap raised "unexpected RPAR" and
  # dropped the connection, for this message and every range holding it.
  test "a Content-Language naming no language is NIL, not an empty list" do
    [ ",", ", ,", " , ", '","' ].each { |value| deliver("Content-Language: #{value}\r\n") }
    deliver("Content-Type: multipart/mixed; boundary=B\r\n",
            "--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\nContent-Language: ,\r\n\r\nx\r\n--B--\r\n")
    deliver("Content-Language: en, fr\r\n")
    c = selected

    structures = strict_fetch(c, "a1", "FETCH 1:* (BODYSTRUCTURE)").map { |attr| attr["BODYSTRUCTURE"] }

    assert_equal [ nil, nil, nil ], structures.first(3).map(&:language)
    assert_equal [ '"', '"' ], structures[3].language
    assert_equal [ nil, nil ], structures[4].parts.map(&:language)
    assert_equal %w[EN FR], structures[5].language
    assert_match(/^\* 1 FETCH \(BODY \("TEXT" "PLAIN" .* 4 1\)\)\r\n/, command(c, "a2", "FETCH 1 (BODY)"))
  end

  # A NUL may travel in neither a quoted string nor a literal.
  test "a PREVIEW of a body that decodes to control characters is plain text" do
    deliver("Content-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n", "#{[ "hello\0world\e[2Jx" ].pack("m0")}\r\n")
    deliver("Content-Type: text/plain\r\nContent-Transfer-Encoding: quoted-printable\r\n", "hello=00world=7F=\r\n")
    deliver("Content-Type: text/plain\r\n", "raw\0nul\r\n")
    c = selected

    previews = strict_fetch(c, "a1", "FETCH 1:* (PREVIEW)").map { |attr| attr["RFC822.TEXT"] }

    assert_equal [ "hello world [2Jx", "hello world", "raw nul" ], previews
  end

  test "no header value reaches a client with a NUL in it" do
    deliver("Comments: a\0b\r\nTo: \"n\0ame\" <t\0o@x.test>\r\nMessage-Id: <i\0d@x>\r\nContent-Description: d\0\xc3\xa9\r\n" \
            "Content-Type: text/plain; na\0me=\"v\0alue\"\r\nContent-Disposition: attach\0ment; filename=\"f\0\"\r\n" \
            "Content-Location: l\0oc\r\nContent-MD5: m\0d5\r\nContent-Id: <c\0id>\r\nContent-Language: e\0n\r\n")
    c = selected

    raw = responses_to(c, "a1", "FETCH 1 (ENVELOPE BODYSTRUCTURE)").first
    attr = strict_fetch(c, "a2", "FETCH 1 (ENVELOPE BODYSTRUCTURE)").first

    refute_includes raw, "\0"
    assert_equal "id@x", attr["ENVELOPE"].message_id[/<(.*)>/, 1]
    assert_equal "name", attr["ENVELOPE"].to.first.name
    assert_equal "d\u00e9".b, attr["BODYSTRUCTURE"].description.b
  end

  # The type and subtype sit where a client expects two short strings.
  # A name that is no RFC 2045 token went out as a literal there.
  test "a Content-Type that names no media type is application/octet-stream" do
    [ "te xt/plain", "text/pl\xc3\xa9in", "text/#{"a" * 600}", "\"text\"/plain", "text/(plain)", "t\0ext/plain" ].each do |type|
      deliver("Content-Type: #{type}\r\n")
    end
    deliver("Content-Type: multipart/\"mi xed\"; boundary=B\r\n", "--B\r\n\r\none\r\n--B\r\n\r\ntwo\r\n--B--\r\n")
    deliver("Content-Type: Text/X-Odd.Type+1\r\n")
    c = selected

    structures = strict_fetch(c, "a1", "FETCH 1:* (BODYSTRUCTURE)").map { |attr| attr["BODYSTRUCTURE"] }

    assert_equal [ %w[APPLICATION OCTET-STREAM] ] * 6, structures.first(6).map { |s| [ s.media_type, s.subtype ] }
    assert_equal [ "MULTIPART", "MIXED", 2 ], [ structures[6].media_type, structures[6].subtype, structures[6].parts.length ]
    assert_equal %w[TEXT X-ODD.TYPE+1], [ structures[7].media_type, structures[7].subtype ]
    assert_match(/^\* 7 FETCH \(BODY\[2\] \{3\}\r\ntwo\)\r\n/, command(c, "a2", "FETCH 7 (BODY.PEEK[2])"))
  end

  # Found by the fuzz: BODY[1.1] of a message/rfc822 part the parser did
  # not descend into (past MAX_DEPTH) raised NoMethodError, logged once
  # per message.
  test "a part number inside an unparsed embedded message is NIL without an error" do
    log = StringIO.new
    @store.instance_variable_set(:@logger, Logger.new(log))
    deliver(("Content-Type: message/rfc822\r\n\r\n" * 21).delete_suffix("\r\n"), "Subject: inner\r\n\r\nx\r\n")
    c = selected

    reply = command(c, "a1", "FETCH 1 (BODY.PEEK[#{([ 1 ] * 22).join(".")}] BODY.PEEK[#{([ 1 ] * 21).join(".")}.HEADER])")

    assert_equal 2, reply.scan(/BODY\[[\d.]+(?:\.HEADER)?\] NIL/).length, reply
    assert_match(/^a1 OK FETCH/, reply)
    refute_match(/NoMethodError|FETCH item .* failed/, log.string)
    assert_nil MailOnRails::Imap::Mime.dig_part(MailOnRails::Imap::Mime.parse(@store.fetch(inbox_id, [ 1 ], true)[:messages][0][:raw]), [ 1 ] * 22)
  end

  # -- L16 -----------------------------------------------------------------------

  # The reviewer's mailbox: message k's References extend one long chain
  # of ids by 63 (64 are kept per message), so 1000 messages build a
  # placeholder tree 63,000 deep.
  def chain_entries(count)
    (0...count).map do |k|
      { num: k + 1, uid: k + 1, date: k, message_id: "m#{k}@x", subject: "s#{k}", reply: false,
        references: (k * 63..k * 63 + 63).map { |i| "c#{i}@x" } }
    end
  end

  def bare_session = Server::Session.new(nil, @store, { tls: :implicit }, nil)

  test "a References chain thousands deep threads in linear time" do
    session = bare_session
    threads = nil

    elapsed = seconds { threads = session.send(:references_threads, chain_entries(2_000)) }

    assert_operator elapsed, :<, 5, "took #{elapsed.round(1)}s (it was 30 s for half as many)"
    # Every message hangs off the one chain of ids nobody has; with the
    # placeholders dissolved they are siblings under one root, in order.
    assert_equal "(#{(1..2_000).map { |n| "(#{n})" }.join})", threads.join
  end

  test "the same mailbox over the wire" do
    300.times do |k|
      refs = (k * 63..k * 63 + 63).map { |i| "c#{i}@x" }
      @store.append(@account_id, "INBOX", msg(id: "m#{k}@x", date: "Mon, 1 Jan 2024 10:00:00 +0000", subject: "s#{k}", refs: refs), [], 1_704_189_000 + k)
    end
    c = selected
    reply = nil

    elapsed = seconds { reply = command(c, "t", "THREAD REFERENCES UTF-8 ALL") }

    assert_operator elapsed, :<, 3, "took #{elapsed.round(1)}s"
    assert_equal "* THREAD (#{(1..300).map { |n| "(#{n})" }.join})\r\n", reply.lines.first
    assert_equal 300, strict_fetch(c, "f", "FETCH 1:* (ENVELOPE BODYSTRUCTURE)").length
  end

  # What the linear path cannot cover - linking roots that already have
  # children under ever deeper nodes - draws on a step budget. Spent, the
  # remaining links are skipped: every message is still in the result,
  # exactly once.
  test "past the loop-check budget THREAD still answers with every message once" do
    entries = []
    # A deep chain, then roots-with-a-child linked under its far end.
    entries << { num: 1, uid: 1, date: 1, message_id: "deep@x", subject: "deep", reply: false,
                 references: (1..60).map { |i| "d#{i}@x" } }
    (2..200).each do |n|
      entries << { num: n, uid: n, date: n, message_id: "kid#{n}@x", subject: "k#{n}", reply: false, references: [ "root#{n}@x" ] }
    end
    (201..210).each do |n|
      entries << { num: n, uid: n, date: n, message_id: "link#{n}@x", subject: "l#{n}", reply: false,
                   references: [ "d60@x" ] + (2..60).map { |r| "root#{r + (n - 201)}@x" } }
    end
    unlimited = bare_session.send(:references_threads, entries.map(&:dup)).join

    limited = with_link_steps(50) { bare_session.send(:references_threads, entries.map(&:dup)).join }

    [ unlimited, limited ].each do |rendered|
      assert_equal (1..210).to_a, rendered.scan(/\d+/).map(&:to_i).sort
      assert_equal rendered.count("("), rendered.count(")")
    end
    refute_equal unlimited, limited, "the budget did cut links short"
  end

  def with_link_steps(steps)
    old = Server::MAX_THREAD_LINK_STEPS
    Server.send(:remove_const, :MAX_THREAD_LINK_STEPS)
    Server.const_set(:MAX_THREAD_LINK_STEPS, steps)
    yield
  ensure
    Server.send(:remove_const, :MAX_THREAD_LINK_STEPS)
    Server.const_set(:MAX_THREAD_LINK_STEPS, old)
  end

  # Merging root threads by subject looked each replaced thread up by a
  # scan of the root list.
  test "thousands of root threads merging by subject stay linear" do
    entries = (1..6_000).map do |n|
      reply = n <= 3_000
      { num: n, uid: n, date: n, message_id: "m#{n}@x", subject: "topic #{reply ? n : n - 3_000}", reply: reply, references: [] }
    end
    threads = nil

    elapsed = seconds { threads = bare_session.send(:references_threads, entries) }

    assert_operator elapsed, :<, 3
    assert_equal 3_000, threads.length
    assert_includes threads, "(3001 1)", "the non-reply roots its subject's thread"
  end
end
