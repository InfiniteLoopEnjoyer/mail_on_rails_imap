# frozen_string_literal: true

require "test_helper"
require "wire_harness"

# Audit 2026-12-22 L35: a session refreshed its snapshot by the selected
# mailbox's NAME while every command acted on its ID. Another session
# renaming the folder and creating the name again split the two: the
# first session listed the new mailbox's messages and fetched, flagged
# and expunged the old one's. The snapshot now only ever comes from the
# mailbox that is selected.
class L35ResyncMailboxIdentityTest < Minitest::Test
  include WireHarness

  def raw(subject) = "From: x@y.test\r\nSubject: #{subject}\r\n\r\n#{subject}\r\n"

  def setup
    super
    @store.create_mailbox(@account_id, "Work")
    %w[OLD-ONE OLD-TWO OLD-THREE].each { |s| @store.append(@account_id, "Work", raw(s), [], nil) }
  end

  def subjects_in(name)
    id = @store.select_mailbox(@account_id, name)[:mailbox_id]
    uids = @store.select_mailbox(@account_id, name)[:messages].map(&:first)
    @store.fetch(id, uids, true)[:messages].map { |m| m[:raw][/Subject: (\S+)/, 1] }
  end

  # The reviewer's sequence, by a second session.
  def rename_and_reuse_the_name
    b = connect
    assert_match(/^b1 OK/, command(b, "b1", "RENAME Work Archive"))
    assert_match(/^b2 OK/, command(b, "b2", "CREATE Work"))
    %w[NEW-ONE NEW-TWO].each_with_index { |s, i| assert_match(/OK \[APPENDUID/, append(b, "b#{3 + i}", "Work", raw(s))) }
  end

  test "a renamed folder whose name was created again is not swapped in" do
    a = connect
    assert_match(/^\* 3 EXISTS/, command(a, "a1", "SELECT Work"))
    rename_and_reuse_the_name

    assert_equal "a2 OK NOOP completed\r\n", command(a, "a2", "NOOP"), "no EXPUNGE, no EXISTS: nothing changed in this mailbox"
    fetched = command(a, "a3", "FETCH 1:* (BODY.PEEK[HEADER.FIELDS (SUBJECT)])")
    assert_equal %w[OLD-ONE OLD-TWO OLD-THREE], fetched.scan(/Subject: (\S+)/).flatten
    command(a, "a4", "STORE 2 +FLAGS (\\Deleted)")
    assert_match(/^\* 2 EXPUNGE\r\na5 OK/, command(a, "a5", "EXPUNGE"))

    assert_equal %w[OLD-ONE OLD-THREE], subjects_in("Archive"), "the message the session was looking at"
    assert_equal %w[NEW-ONE NEW-TWO], subjects_in("Work")
  end

  test "the session follows its mailbox through another session's rename" do
    a = connect
    command(a, "a1", "SELECT Work")
    b = connect
    command(b, "b1", "RENAME Work Archive")
    append(b, "b2", "Archive", raw("LATER"))

    assert_match(/\A\* 4 EXISTS\r\na2 OK/, command(a, "a2", "NOOP"))
    # ...including its name: an APPEND there now shows up at once.
    assert_match(/^\* 5 EXISTS\r\na3 OK/, append(a, "a3", "Archive", raw("MINE")))
  end

  test "a selected mailbox deleted by another session ends the session with BYE" do
    a = connect
    command(a, "a1", "SELECT Work")
    b = connect
    assert_match(/^b1 OK/, command(b, "b1", "DELETE Work"))

    a.write("a2 NOOP\r\n")
    assert_equal "* BYE Selected mailbox no longer exists\r\n", a.gets("\r\n")
    assert_nil a.gets("\r\n"), "no tagged reply follows a BYE; the connection closes"
  end

  test "deleted and created again under the same name is still gone" do
    a = connect
    command(a, "a1", "SELECT Work")
    b = connect
    command(b, "b1", "DELETE Work")
    command(b, "b2", "CREATE Work")
    append(b, "b3", "Work", raw("NEW"))

    a.write("a2 NOOP\r\n")
    assert_equal "* BYE Selected mailbox no longer exists\r\n", a.gets("\r\n")
  end

  test "an idling session whose mailbox is deleted gets the BYE at its next poll" do
    old = MailOnRails::ImapServer.const_defined?(:IDLE_POLL_SECONDS, false)
    MailOnRails::ImapServer.const_set(:IDLE_POLL_SECONDS, 0.05) unless old
    a = connect
    command(a, "a1", "SELECT Work")
    a.write("a2 IDLE\r\n")
    assert_equal "+ idling\r\n", a.gets("\r\n")
    @store.delete_mailbox(@account_id, "Work")

    assert_equal "* BYE Selected mailbox no longer exists\r\n", a.gets("\r\n")
    assert_nil a.gets("\r\n")
  ensure
    MailOnRails::ImapServer.send(:remove_const, :IDLE_POLL_SECONDS) unless old
  end

  # A store that predates refresh_mailbox is asked by name, and its
  # answer is used only when it is the selected mailbox's.
  class ByNameStore < MailOnRails::Imap::Store::Memory
    undef_method :refresh_mailbox
  end

  test "a store without refresh_mailbox never hands over another mailbox's snapshot" do
    @store = ByNameStore.new
    @account_id = @store.add_account(email: EMAIL, password: PASSWORD)
    @store.create_mailbox(@account_id, "Work")
    %w[OLD-ONE OLD-TWO OLD-THREE].each { |s| @store.append(@account_id, "Work", raw(s), [], nil) }
    a = connect
    command(a, "a1", "SELECT Work")
    append(a, "a2", "Work", raw("OLD-FOUR"))
    assert_match(/\Aa3 OK/, command(a, "a3", "NOOP"), "the same mailbox by name still refreshes")
    rename_and_reuse_the_name

    a.write("a4 NOOP\r\n")
    assert_equal "* BYE Selected mailbox no longer exists\r\n", a.gets("\r\n")
    assert_equal %w[OLD-ONE OLD-TWO OLD-THREE OLD-FOUR], subjects_in("Archive")
  end

  test "a store fault during the refresh is not the mailbox being gone" do
    a = connect
    command(a, "a1", "SELECT Work")
    @store.define_singleton_method(:refresh_mailbox) { |*| { error: "boom", code: :internal } }

    assert_equal "a2 OK NOOP completed\r\n", command(a, "a2", "NOOP")
    assert_match(/^\* 1 FETCH/, command(a, "a3", "FETCH 1 (UID)"))
  end
end
