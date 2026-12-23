# frozen_string_literal: true

require_relative "test_helper"

# Audit 2026-12-22 L32, backend side. Two sessions expunging or moving
# the same messages each loaded the rows and acted on them: storage
# accounting went negative, tombstones doubled, a MOVE left two copies.
# The rows are now locked as they are loaded (FOR UPDATE), so the second
# session waits and finds them gone; a message that vanishes anyway is
# skipped.
class L32ExpungeMoveRacesTest < MailOnRails::Testing::Database::TestCase
  RAW = "From: a@example.org\r\nSubject: s\r\n\r\n#{"x" * 2_000}\r\n"

  def backend = @backend ||= MailOnRails::Store::ImapBackend.new

  def account
    @account ||= MailOnRails::EmailAccount.create!(email: "bob@example.test", password: "a-long-test-password")
  end

  def inbox = account.find_mailbox("INBOX")

  def seed(count, flags: [])
    count.times.map { MailOnRails::EmailMessage.deliver_raw(inbox, RAW, flags: flags).uid }
  end

  def row_locks? = !MailOnRails::Record.connection_db_config.adapter.match?(/sqlite/i)

  def used_bytes = account.reload.used_bytes
  def stored_bytes = MailOnRails::EmailMessage.joins(:mailbox).where(mailboxes_table => { email_account_id: account.id }).sum(:size)
  def mailboxes_table = MailOnRails::Mailbox.table_name

  # Both calls start together, each on its own connection.
  def together(&call)
    gate = Queue.new
    threads = 2.times.map do
      Thread.new do
        gate.pop
        call.call
      ensure
        MailOnRails::Record.connection_handler.clear_active_connections!
      end
    end
    2.times { gate << true }
    threads.map { |t| t.value }
  end

  test "the expunge and move queries take row locks" do
    skip "SQLite has no row locks; its single writer serializes the section" unless row_locks?
    uids = seed(2, flags: [ "\\Deleted" ])
    statements = []
    subscription = ActiveSupport::Notifications.subscribe("sql.active_record") { |event| statements << event.payload[:sql] }

    backend.move(inbox.id, [ uids.first ], "Trash")
    backend.expunge(inbox.id)

    locked = statements.grep(/FOR UPDATE/)
    assert(locked.any? { |sql| sql.match?(/LIKE/i) }, "expunge loads its rows FOR UPDATE")
    assert_operator locked.length, :>=, 2
  ensure
    ActiveSupport::Notifications.unsubscribe(subscription)
  end

  test "two sessions expunging the same messages remove each once" do
    skip "needs concurrent writers" unless row_locks?
    uids = seed(120, flags: [ "\\Deleted" ])
    inbox_id = inbox.id

    results = together { backend.expunge(inbox_id) }

    assert_equal uids, results.flat_map { |r| r[:uids] }.sort, "each uid reported by exactly one session"
    assert_equal 0, used_bytes
    assert_equal stored_bytes, used_bytes
    assert_equal 120, MailOnRails::ExpungedMessage.where(mailbox_id: inbox_id).count
  end

  test "two sessions moving the same messages leave one copy of each" do
    skip "needs concurrent writers" unless row_locks?
    uids = seed(120)
    inbox_id = inbox.id
    before = used_bytes

    results = together { backend.move(inbox_id, uids, "Trash") }

    results.each { |r| assert_nil r[:error], r.inspect }
    assert_equal uids, results.flat_map { |r| r[:src_uids] }.sort
    assert_equal 120, account.find_mailbox("Trash").email_messages.count
    assert_equal 0, inbox.email_messages.count
    assert_equal before, used_bytes
    assert_equal stored_bytes, used_bytes
  end

  # The adapter-independent half: whatever let the row go, the move of
  # the others stands and the reply names only what moved.
  test "a message that vanishes mid-move is skipped, not an error" do
    uids = seed(3)
    gone = uids[1]
    original = MailOnRails::EmailMessage.instance_method(:move_to!)
    MailOnRails::EmailMessage.define_method(:move_to!) do |dest, **options|
      raise ActiveRecord::RecordNotFound, "message #{id} is gone" if uid == gone

      original.bind_call(self, dest, **options)
    end

    result = backend.move(inbox.id, uids, "Trash")

    assert_nil result[:error]
    assert_equal uids - [ gone ], result[:src_uids]
    assert_equal 2, result[:dest_uids].length
    assert_equal 2, account.find_mailbox("Trash").email_messages.count
  ensure
    MailOnRails::EmailMessage.define_method(:move_to!, original)
  end

  test "expunge still removes only the deleted messages, all of them or the listed ones" do
    kept = seed(2)
    doomed = seed(3, flags: [ "\\Deleted" ])

    assert_equal [ doomed.first ], backend.expunge(inbox.id, [ doomed.first, kept.first ])[:uids]
    result = backend.expunge(inbox.id)

    assert_equal doomed.drop(1), result[:uids]
    assert_equal inbox.reload.highest_modseq, result[:highest_modseq]
    assert_equal kept, inbox.email_messages.order(:uid).pluck(:uid)
    assert_equal stored_bytes, used_bytes
  end
end
