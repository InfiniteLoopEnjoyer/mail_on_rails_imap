# frozen_string_literal: true

require_relative "test_helper"

# A client's MOVE/COPY/APPEND across the Junk boundary is the user's spam
# verdict: the backend records a SenderRule and enqueues rspamd learning,
# and never lets that bookkeeping break the IMAP operation itself.
#
# Only mail the mailroom scored trains the classifier (audit 2026-12-22
# L29, JunkFeedback.learnable?): a message a client uploaded itself still
# writes the sender rule, and teaches nothing. The fixtures that expect a
# learn job are therefore delivered with a verdict, as the mailroom
# files them.
class ImapBackendJunkFeedbackTest < MailOnRails::Testing::Database::TestCase
  RAW = "From: Spammer@Remote.TEST\r\nTo: bob@example.test\r\nSubject: hi\r\n\r\nbody\r\n"

  def setup
    super
    enqueued.clear
    @account_id = MailOnRails::EmailAccount.create!(email: "bob@example.test", password: "a-long-test-password").id
    @store = MailOnRails::Store::ImapBackend.new
  end

  attr_reader :store, :account_id

  def account = MailOnRails::EmailAccount.find(account_id)
  def mailbox_id(name) = store.select_mailbox(account_id, name)[:mailbox_id]
  def append(name, raw = RAW) = store.append(account_id, name, raw, [], nil)[:uid]

  # A message as the mailroom files it into INBOX: scored, not spam.
  def deliver(name = "INBOX")
    mailbox = account.find_mailbox(name)
    MailOnRails::EmailMessage.deliver_raw(mailbox, RAW, spam_score: 1.0, spam_threshold: 6.0, spam_action: "no action").uid
  end

  # ...and as it files spam into Junk.
  def seed_junk
    MailOnRails::EmailMessage.deliver_raw(account.junk_mailbox, RAW, spam_score: 9.0, spam_threshold: 6.0,
                                          spam_action: "add header").uid
  end

  def enqueued
    MailOnRails::LearnSpamJob.queue_adapter.enqueued_jobs
  end

  def learn_classes
    enqueued.select { |job| job[:job] == MailOnRails::LearnSpamJob }.map { |job| job[:args].last }
  end

  def rules
    account.sender_rules.order(:address).pluck(:address, :verdict, :source)
  end

  test "MOVE into Junk denies the sender and learns spam" do
    uid = deliver
    enqueued.clear

    result = store.move(mailbox_id("INBOX"), [ uid ], "Junk")

    assert_equal [ uid ], result[:src_uids]
    assert_equal 1, result[:dest_uids].size
    assert_equal [ [ "spammer@remote.test", "deny", "imap" ] ], rules
    assert_equal [ "spam" ], learn_classes
    learned = MailOnRails::EmailMessage.find(enqueued.last[:args].first)
    assert_equal result[:dest_uids], [ learned.uid ], "the job names the row in Junk"
  end

  test "MOVE out of Junk to INBOX flips the sender to allow and learns ham" do
    MailOnRails::SenderRule.record!(account, "spammer@remote.test", "deny", source: "imap")
    uid = seed_junk

    store.move(mailbox_id("Junk"), [ uid ], "INBOX")

    assert_equal [ [ "spammer@remote.test", "allow", "imap" ] ], rules
    assert_equal [ "ham" ], learn_classes
  end

  test "MOVE from Junk to Trash is not a verdict" do
    uid = seed_junk

    store.move(mailbox_id("Junk"), [ uid ], "Trash")

    assert_empty rules
    assert_empty learn_classes
  end

  test "COPY into Junk is a spam verdict and keeps the source copy" do
    uid = deliver
    enqueued.clear

    result = store.copy(mailbox_id("INBOX"), [ uid ], "Junk")

    assert_equal 1, result[:dest_uids].size
    assert_equal [ uid ], store.select_mailbox(account_id, "INBOX")[:messages].map(&:first)
    assert_equal [ [ "spammer@remote.test", "deny", "imap" ] ], rules
    assert_equal [ "spam" ], learn_classes
  end

  # Audit 2026-12-22 L32: a copy used to drop what the mailroom recorded
  # about the original, so the COPY half of a COPY + \Deleted + EXPUNGE
  # "move" into Junk had no provenance to learn from.
  test "COPY carries the original's recorded verdicts to the copy" do
    mailbox = account.find_mailbox("INBOX")
    original = MailOnRails::EmailMessage.deliver_raw(mailbox, RAW, authenticated_as: nil,
                                                     auth_results: "spf=pass; dkim=pass; dmarc=pass",
                                                     scan_status: "clean", spam_score: 2.5, spam_threshold: 6.0,
                                                     spam_action: "no action")

    result = store.copy(mailbox.id, [ original.uid ], "Trash")

    copy = account.find_mailbox("Trash").email_messages.find_by!(uid: result[:dest_uids].first)
    columns = %w[authenticated_as auth_results scan_status virus_name spam_score spam_threshold spam_action]
    assert_equal original.attributes.slice(*columns), copy.attributes.slice(*columns)
    assert copy.arrived_through_mailroom?
  end

  test "APPEND into Junk writes the sender rule and teaches nothing; APPEND elsewhere is no verdict" do
    append("INBOX")
    append("Trash")
    assert_empty rules
    assert_empty learn_classes

    append("Junk")
    assert_equal [ [ "spammer@remote.test", "deny", "imap" ] ], rules
    assert_empty learn_classes, "an upload has no mailroom verdict behind it"
  end

  test "MOVE and COPY of uploaded mail into Junk write the rule and teach nothing" do
    moved = append("INBOX")
    copied = append("INBOX")
    enqueued.clear

    store.move(mailbox_id("INBOX"), [ moved ], "Junk")
    store.copy(mailbox_id("INBOX"), [ copied ], "Junk")

    assert_equal [ [ "spammer@remote.test", "deny", "imap" ] ], rules
    assert_empty learn_classes
  end

  test "a batch MOVE into Junk writes one rule and one learn per message" do
    uids = 3.times.map { deliver }
    enqueued.clear

    store.move(mailbox_id("INBOX"), uids, "Junk")

    assert_equal 1, account.sender_rules.count
    assert_equal %w[spam spam spam], learn_classes
  end

  test "learning is enqueued only after the move's transaction commits" do
    uid = deliver
    enqueued.clear
    seen_inside = nil

    MailOnRails::SenderRule.singleton_class.alias_method(:record_without_probe!, :record!)
    probe = enqueued
    MailOnRails::SenderRule.define_singleton_method(:record!) do |*args, **kwargs|
      seen_inside = probe.size
      record_without_probe!(*args, **kwargs)
    end

    store.move(mailbox_id("INBOX"), [ uid ], "Junk")

    assert_equal 0, seen_inside
    assert_equal [ "spam" ], learn_classes
  ensure
    MailOnRails::SenderRule.singleton_class.alias_method(:record!, :record_without_probe!)
    MailOnRails::SenderRule.singleton_class.remove_method(:record_without_probe!)
  end

  test "a failing rule write does not turn the MOVE into an error" do
    uid = append("INBOX")
    enqueued.clear
    MailOnRails::SenderRule.singleton_class.alias_method(:record_without_failure!, :record!)
    MailOnRails::SenderRule.define_singleton_method(:record!) { |*| raise "boom" }

    result = store.move(mailbox_id("INBOX"), [ uid ], "Junk")

    assert_nil result[:error]
    assert_equal [ uid ], result[:src_uids]
    assert_equal [], store.select_mailbox(account_id, "INBOX")[:messages]
    assert_equal 1, store.select_mailbox(account_id, "Junk")[:messages].size
    assert_empty rules
    assert_empty learn_classes
  ensure
    MailOnRails::SenderRule.singleton_class.alias_method(:record!, :record_without_failure!)
    MailOnRails::SenderRule.singleton_class.remove_method(:record_without_failure!)
  end

  # M6 (audit 2026-11-17): a canary session is read-only at the IMAP
  # layer, and behind that the store's own writes into a honeypot account
  # teach nothing - no sender rule, no learn job for the classifier that
  # scores every real account's mail.
  test "APPEND, COPY and MOVE across Junk in a honeypot account teach nothing" do
    canary = MailOnRails::EmailAccount.create!(email: "canary@example.test", password: "a-long-test-password",
                                               honeypot: true)
    inbox = store.select_mailbox(canary.id, "INBOX")[:mailbox_id]
    canary.junk_mailbox
    enqueued.clear

    appended = store.append(canary.id, "Junk", RAW, [], nil)[:uid]
    uid = store.append(canary.id, "INBOX", RAW, [], nil)[:uid]
    copied = store.copy(inbox, [ uid ], "Junk")
    moved = store.move(inbox, [ uid ], "Junk")
    junk = store.select_mailbox(canary.id, "Junk")[:mailbox_id]
    rescued = store.move(junk, [ appended ], "INBOX")

    [ copied, moved, rescued ].each { |result| assert_nil result[:error] }
    assert_empty canary.sender_rules
    assert_empty learn_classes
  end
end
