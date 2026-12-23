# frozen_string_literal: true

require_relative "test_helper"
require "mail_on_rails/imap_server"

# Audit 2026-12-22 L31, store side: the model bounds what one message may
# carry in keywords; the session and the memory store, which load without
# the model, carry the same numbers, and the backend reports a write the
# model refuses as code :limit (NO [LIMIT]) rather than as a store fault.
class L31KeywordBoundsTest < MailOnRails::Testing::Database::TestCase
  RAW = "From: a@example.org\r\nSubject: s\r\n\r\nbody\r\n"

  def backend = @backend ||= MailOnRails::Store::ImapBackend.new

  def account
    @account ||= MailOnRails::EmailAccount.create!(email: "bob@example.test", password: "a-long-test-password")
  end

  def inbox = account.find_mailbox("INBOX")
  def keywords(prefix, count) = (1..count).map { |i| "#{prefix}#{i}" }

  test "the session and the memory store carry the model's bounds" do
    model = MailOnRails::EmailMessage

    assert_equal [ model::MAX_KEYWORDS, model::MAX_KEYWORD_BYTES ],
                 [ MailOnRails::ImapServer::MAX_KEYWORDS, MailOnRails::ImapServer::MAX_MESSAGE_KEYWORD_BYTES ]
    assert_equal [ model::MAX_KEYWORDS, model::MAX_KEYWORD_BYTES ],
                 [ MailOnRails::Imap::Store::Memory::MAX_KEYWORDS, MailOnRails::Imap::Store::Memory::MAX_KEYWORD_BYTES ]
  end

  test "the session's check and the model's agree on the edge" do
    session = MailOnRails::ImapServer::Session.new(nil, backend, { tls: :implicit }, nil)
    lists = [ keywords("k", 32), keywords("k", 33), keywords("k", 32) + %w[\\Seen \\Deleted],
              [ "a" * 255 ] * 4, [ "a" * 255, "b" * 255, "c" * 255, "d" * 255, "efghi" ], [ "x" * 1024 ], [ "x" * 1025 ] ]

    lists.each do |flags|
      assert_equal MailOnRails::EmailMessage.keywords_within_limits?(flags), !session.send(:keywords_over_limit?, flags), flags.length
    end
  end

  test "a STORE that would take one message past the bound is :limit and changes none" do
    first = MailOnRails::EmailMessage.deliver_raw(inbox, RAW)
    full = MailOnRails::EmailMessage.deliver_raw(inbox, RAW, flags: keywords("k", 30))

    result = backend.store_flags(inbox.id, [ first.uid, full.uid ], "+", keywords("n", 3))

    assert_equal({ error: "too many keywords on a message", code: :limit }, result)
    assert_empty first.reload.flags, "the message that had room was not changed either"
    assert_equal 30, full.reload.flags.length
    assert_equal 2, backend.store_flags(inbox.id, [ first.uid, full.uid ], "+", [ "\\Seen", "n1", "n2" ])[:messages].length
  end

  test "an APPEND with more keywords than a message may carry is :limit and stores nothing" do
    result = backend.append(account.id, "INBOX", RAW, keywords("k", 33), nil)

    assert_equal :limit, result[:code]
    assert_equal 0, inbox.email_messages.count
    assert backend.append(account.id, "INBOX", RAW, keywords("k", 32) + [ "\\Seen" ], nil)[:uid]
  end
end
