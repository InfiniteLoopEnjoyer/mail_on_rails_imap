# frozen_string_literal: true

require "active_support/key_generator"
require "concurrent/map"
require "mail_on_rails/clamav_scanner"
require "mail_on_rails/junk_feedback"
require "mail_on_rails/scram"
require "mail_on_rails/imap/store/memory" # Imap::Store.missing_uid_ranges
require_relative "account_slots"

module MailOnRails
  module Store
    # The app-side implementation of the IMAP store contract: everything
    # the IMAP server is allowed to do, on Active Record, in the same
    # process as the unified mail server (see docs/store_contract.md).
    class ImapBackend < Base
      # Rows loaded per query inside COPY/MOVE: the IMAP session already
      # batches what it asks for, but a store call must not load a whole
      # uid list of raw messages either.
      COPY_BATCH = 100
      # ...and no more than this many message bytes per batch (plus one
      # message): a hundred rows of mail at the size SMTP accepts would be
      # gigabytes in one result set.
      COPY_BATCH_BYTES = 32 * 1024 * 1024

      # The message's bytes (raw) and its extracted text (body_text) live
      # in the same table row as its uid and flags, and a full-row load
      # ships them: selecting a mailbox, a NOOP, every IDLE poll, a flag
      # change and an expunge each used to read the entire contents of
      # every message they touched - whatever anyone had mailed in - to
      # get at a few integers. Every query below that does not hand the
      # bytes to its caller names its columns.
      FETCH_COLUMNS = %i[id mailbox_id uid flags internal_date size modseq email_object_id thread_id created_at].freeze
      FLAG_COLUMNS = %i[id mailbox_id uid flags modseq].freeze
      EXPUNGE_COLUMNS = %i[id mailbox_id uid flags size].freeze

      # Store calls one account's sessions may have in flight at once in
      # this process. Each call holds a database connection for as long
      # as it runs, and the daemon's pool is small (16 in the reference
      # deployment): three sessions of one account running slow searches
      # once held every connection, and every other account's LOGIN
      # failed after waiting five seconds for one (audit 2026-12-22 M13).
      # Four leaves three quarters of that pool to everyone else and is
      # more than one mail client uses at a time; the fifth call waits
      # for a slot without holding a connection. Logins take no slot.
      ACCOUNT_STORE_CALLS = 4
      # Shared by every backend in the process, as the pool is.
      ACCOUNT_SLOTS = AccountSlots.new(ACCOUNT_STORE_CALLS)
      # mailbox id => account id, learned when a mailbox is selected (a
      # mailbox never changes account), so that the calls that name only
      # a mailbox find their account's slots without a query of their own.
      MAILBOX_ACCOUNTS = Concurrent::Map.new

      # How long one search query (search_text, search_header,
      # search_meta) may run before the database cancels it; the session
      # answers NO [LIMIT]. No search of an ordinary mailbox comes near
      # it: the indexed ones take milliseconds, and the widest scan left
      # (a BODY re-check of BODY_RECHECK_MAX messages) under half a
      # second on the development machine. Long enough that a busy or
      # slow database does not fail honest searches, short enough that a
      # command's worth of them (the session allows 16 store-answered
      # keys) is about a minute at the very worst.
      SEARCH_STATEMENT_TIMEOUT_MS = 4_000
      # Candidates a BODY search re-checks against the body text (see
      # search_text): the newest this many of the messages the index
      # matched. Each costs the database a case-folded read of up to
      # 100,000 characters - 0.8 ms measured on PostgreSQL 16 - so this
      # many is 0.4 s there, and still inside the statement timeout on
      # hardware several times slower.
      BODY_RECHECK_MAX = 500

      # Quarantine holds flagged malware and is reachable only through the
      # web review UI, never over IMAP: it is hidden from LIST and every
      # by-name operation resolves it to "no such mailbox", so a client can
      # neither SELECT/STATUS/APPEND it nor COPY/MOVE across it, and cannot
      # tell it apart from a name that was never created.
      def list_mailboxes(account_id)
        for_account(account_id) do
          account = EmailAccount.find(account_id)
          { mailboxes: account.mailboxes.where.not(name: Mailbox::QUARANTINE).order(:name).pluck(:name) }
        end
      end

      def create_mailbox(account_id, name)
        for_account(account_id) do
          # Quarantine is reserved: a client must not create one (which
          # would mix its own mail into the malware review folder) - report
          # the same collision as any existing name.
          next { error: "mailbox exists", code: :exists } if reserved_quarantine?(name)

          account = EmailAccount.find(account_id)
          next { error: "mailbox exists", code: :exists } if account.find_mailbox(name)

          mailbox = account.mailboxes.create!(name: name)
          { mailbox_object_id: mailbox_object_id(mailbox) }
        rescue ActiveRecord::RecordInvalid => e
          unusable_mailbox_name(e)
        end
      end

      # The Mailbox model has the last word on what a folder may be called
      # (it guards every writer, not only IMAP), and its rules go beyond
      # what the session checks before calling: edge whitespace, a second
      # "inbox", a child that a parent's rename would push past the length
      # or depth bound. A name it refuses is the client's request being
      # declined - :cannot, which the session answers NO [CANNOT] - not a
      # store fault for db's handler to log at error level. The reason is
      # one of the model's own fixed strings, never client bytes. Anything
      # else that fails validation is still a fault and re-raised.
      def unusable_mailbox_name(invalid)
        errors = invalid.record.errors
        raise invalid if errors[:name].empty?
        # The uniqueness check losing a race with another session's CREATE.
        return { error: "mailbox exists", code: :exists } if errors.of_kind?(:name, :taken)

        { error: "invalid mailbox name (#{errors[:name].first})", code: :cannot }
      end

      # MAILBOXID (RFC 8474): pk + uid_validity - survives rename, never
      # reused (pks are monotonic; validity disambiguates any reuse).
      def mailbox_object_id(mailbox)
        "M#{mailbox.id}-#{mailbox.uid_validity}"
      end

      def delete_mailbox(account_id, name)
        for_account(account_id) do
          mailbox = find_visible_mailbox(EmailAccount.find(account_id), name)
          next { error: "no such mailbox", code: :notfound } unless mailbox

          mailbox.destroy!
          {}
        end
      end

      # Renames the mailbox and everything under it in the "/" hierarchy.
      def rename_mailbox(account_id, from, to)
        for_account(account_id) do
          account = EmailAccount.find(account_id)
          # Quarantine is neither a rename source (invisible) nor a rename
          # target (reserved).
          next { error: "no such mailbox", code: :notfound } if reserved_quarantine?(from)
          next { error: "mailbox exists", code: :exists } if reserved_quarantine?(to)

          mailbox = account.find_mailbox(from)
          next { error: "no such mailbox", code: :notfound } unless mailbox
          next { error: "mailbox exists", code: :exists } if account.find_mailbox(to)

          Mailbox.transaction do
            prefix = "#{mailbox.name}/"
            # "!" as the explicit LIKE escape: SQLite has no default escape
            # character and MySQL double-processes backslashes.
            escaped = Mailbox.sanitize_sql_like(prefix, "!")
            account.mailboxes.where("name LIKE ? ESCAPE '!'", "#{escaped}%").find_each do |child|
              child.update!(name: to + child.name[mailbox.name.length..])
            end
            mailbox.update!(name: to)
          end
          {}
        rescue ActiveRecord::RecordInvalid => e
          # Raised by the mailbox or by any child being renamed with it;
          # the transaction has rolled the whole rename back.
          unusable_mailbox_name(e)
        end
      end

      def select_mailbox(account_id, name)
        for_account(account_id) do
          mailbox = find_visible_mailbox(EmailAccount.find(account_id), name)
          next { error: "no such mailbox", code: :notfound } unless mailbox

          snapshot(account_id, mailbox)
        end
      end

      # The select_mailbox answer for a mailbox the session already has
      # selected, found by its id: what a session refreshes its snapshot
      # from. A name can come to mean another mailbox while a session
      # holds it (rename, or delete and create again, from a second
      # session); the id cannot. The mailbox's current name comes back
      # with it. notfound once the mailbox is gone - or is not this
      # account's.
      def refresh_mailbox(account_id, mailbox_id)
        for_account(account_id) do
          mailbox = Mailbox.find_by(id: mailbox_id, email_account_id: account_id)
          next { error: "no such mailbox", code: :notfound } if mailbox.nil? || reserved_quarantine?(mailbox.name)

          snapshot(account_id, mailbox)
        end
      end

      def status(account_id, name)
        for_account(account_id) do
          mailbox = find_visible_mailbox(EmailAccount.find(account_id), name)
          next { error: "no such mailbox", code: :notfound } unless mailbox

          {
            messages: mailbox.email_messages.count,
            unseen: mailbox.unseen_count,
            uid_next: mailbox.uid_next,
            uid_validity: mailbox.uid_validity,
            highest_modseq: mailbox.highest_modseq,
            size: mailbox.email_messages.sum(:size),
            mailbox_object_id: mailbox_object_id(mailbox)
          }
        end
      end

      # Returns per-message metadata for the given UIDs; raw message bytes are
      # included only when requested (they can be large).
      def fetch(mailbox_id, uids, with_raw)
        for_mailbox(mailbox_id) do
          scope = EmailMessage.where(mailbox_id: mailbox_id, uid: uids).order(:uid)
          scope = scope.select(*FETCH_COLUMNS, *(:raw if with_raw))
          messages = scope.map do |m|
            entry = {
              uid: m.uid,
              flags: m.flags,
              internal_date: m.internal_date.to_i,
              size: m.size,
              modseq: m.modseq,
              email_id: m.email_object_id,
              # THREADID (RFC 8474): resolved at delivery time from the
              # message's References/In-Reply-To ancestry.
              thread_id: m.thread_id,
              # SAVEDATE (RFC 8514): when the row entered this mailbox -
              # COPY/MOVE create fresh rows, so created_at is exactly it.
              saved_date: m.created_at.to_i
            }
            entry[:raw] = m.raw.to_s if with_raw
            entry
          end
          { messages: messages }
        end
      end

      # mode: "+" adds, "-" removes, "=" replaces. Flags are
      # case-insensitive atoms: adding a case-variant of a present flag is
      # a no-op (first-seen spelling kept), removal matches any case, and
      # a store that changes nothing claims no new modseq.
      #
      # One transaction: the model refuses a message more keywords than
      # it may carry (EmailMessage::MAX_KEYWORDS, MAX_KEYWORD_BYTES), and
      # a store refused for one message - code :limit - changes none.
      def store_flags(mailbox_id, uids, mode, flags)
        for_mailbox(mailbox_id) do
          updated = EmailMessage.transaction do
            EmailMessage.where(mailbox_id: mailbox_id, uid: uids).select(*FLAG_COLUMNS).map do |m|
              new_flags =
                case mode
                when "+" then m.flags + flags.reject { |f| m.flags.any? { |e| e.casecmp?(f) } }
                when "-" then m.flags.reject { |e| flags.any? { |f| e.casecmp?(f) } }
                else flags
                end
              m.update!(flags: new_flags) if new_flags.sort != m.flags.sort
              [ m.uid, m.flags, m.modseq ]
            end
          end
          { messages: updated }
        rescue ActiveRecord::RecordInvalid => e
          too_many_keywords(e)
        end
      end

      # The keyword bound, the one validation a flag write can fail; any
      # other invalid record is a fault and re-raised for db to report.
      def too_many_keywords(invalid)
        raise invalid if invalid.record.errors[:flags].empty?

        { error: "too many keywords on a message", code: :limit }
      end

      # uids: nil removes every \Deleted message; a list restricts removal
      # to \Deleted messages with those UIDs (UID EXPUNGE).
      #
      # The rows are locked for the removal (FOR UPDATE on PostgreSQL and
      # MySQL): two sessions expunging the same messages used to load the
      # same rows and each destroy them, and both reported every uid. The
      # second now waits, finds the rows gone and removes nothing.
      def expunge(mailbox_id, uids = nil)
        for_mailbox(mailbox_id) do
          mailbox = Mailbox.find(mailbox_id)
          # The LIKE is only an index-free prefilter over the
          # JSON-serialized flags column (backslash-in-LIKE semantics
          # differ across adapters, so the pattern skips the "\"; LOWER
          # because IMAP flags are case-insensitive atoms and PostgreSQL's
          # LIKE is not); the Ruby check on the loaded rows is the exact,
          # case-insensitive (RFC 3501) match.
          deleted = EmailMessage.where(mailbox_id: mailbox_id)
                                .where("LOWER(flags) LIKE ?", "%deleted%")
                                .select(*EXPUNGE_COLUMNS)
                                .order(:uid)
                                .lock
          deleted = deleted.where(uid: uids) if uids
          removed = EmailMessage.transaction do
            doomed = deleted.select { |m| m.flags.any? { |f| f.casecmp?("\\Deleted") } }
            doomed.each(&:destroy!)
            doomed.map(&:uid)
          end
          # The post-expunge modseq rides the tagged OK as HIGHESTMODSEQ
          # (RFC 7162); tombstone recording above just advanced it.
          { uids: removed, highest_modseq: mailbox.reload.highest_modseq }
        end
      end

      # APPEND is an authenticated write path with no scan in front of it
      # (unlike inbound mail, which the mailroom scans), so it scans here
      # (whenever SMTP_CLAMAV_ADDR is configured). Infected uploads are
      # refused - the IMAP server renders the envelope as
      # "NO APPEND failed: ...". The refusal is deliberately generic: the
      # signature name goes to the server log only, because an APPEND that
      # echoes it hands an authenticated attacker (or a stolen mailbox
      # password) a fast oracle for tuning malware packing against the
      # scanner. A scanner outage answers NO [UNAVAILABLE] and the client
      # retries, mirroring the SMTP edge's 451 (imap_append_fail_closed,
      # default on). Deployments that would rather keep mail clients
      # working through clamd downtime - storing the user's own
      # Sent/Drafts copies flagged "unscanned" for the rescan job to catch
      # up on - set imap_append_fail_closed to 0 and accept that a stolen
      # mailbox password can park malware in Sent during the outage.
      #
      # The scan runs between two db blocks, never inside one: the executor
      # keeps its pool connection leased until the block completes, so a
      # slow clamd (up to the 10s scan timeout) inside the block would pin
      # a connection per concurrent APPEND and starve the pool.
      def append(account_id, mailbox_name, raw, flags, internal_date_epoch)
        mailbox = for_account(account_id) { find_visible_mailbox(EmailAccount.find(account_id), mailbox_name) }
        return { error: "no such mailbox", code: :notfound } unless mailbox
        # A store error on the lookup comes back as the error hash.
        return mailbox if mailbox.is_a?(Hash)

        scan_status = nil
        if MailOnRails::ClamavScanner.enabled?
          result = MailOnRails::ClamavScanner.scan(raw)
          if result.infected?
            log(:warn, "IMAP APPEND refused for account #{account_id}: virus #{result.virus}")
            return { error: "message rejected: virus detected", code: :infected }
          end
          if result.unavailable? && Settings[:imap_append_fail_closed]
            log(:error, "IMAP APPEND deferred for account #{account_id}: virus scanner unavailable")
            return { error: "virus scanner unavailable, try again later", code: :unavailable }
          end
          scan_status = result.clean? ? "clean" : "unscanned"
        end

        for_account(account_id) do
          internal_date = internal_date_epoch && Time.zone.at(internal_date_epoch)
          begin
            message = EmailMessage.deliver_raw(mailbox, raw, flags: flags, internal_date: internal_date,
                                               scan_status: scan_status)
          rescue EmailMessage::OverQuota => e
            next { error: e.message, code: :overquota }
          rescue ActiveRecord::RecordInvalid => e
            next too_many_keywords(e)
          end
          # Some clients "move" with APPEND + \Deleted + EXPUNGE; an APPEND
          # into Junk is the user's spam verdict either way. DB writes and
          # an after-commit enqueue only - no network inside the db block.
          MailOnRails::JunkFeedback.filed(message, from: nil, to: mailbox, source: "imap")
          { uid: message.uid, uid_validity: mailbox.uid_validity }
        end
      end

      def copy(mailbox_id, uids, dest_name)
        for_mailbox(mailbox_id) do
          source = Mailbox.find(mailbox_id)
          dest = find_visible_mailbox(source.email_account, dest_name)
          next { error: "no such mailbox", code: :notfound } unless dest

          src_uids = []
          dest_uids = []
          begin
            # One transaction so an over-quota refusal midway leaves
            # nothing half-copied.
            EmailMessage.transaction do
              each_message_batch(mailbox_id, uids) do |m|
                # Same bytes, same verdicts - no rescan on copy, and
                # the copy keeps what the mailroom recorded about the
                # original (as move_to! does): without it a copy has no
                # provenance, and a COPY-emulated move into Junk would
                # write the sender rule but never train the classifier.
                copied = EmailMessage.deliver_raw(dest, m.raw, flags: m.flags, internal_date: m.internal_date,
                                                  authenticated_as: m.authenticated_as, auth_results: m.auth_results,
                                                  scan_status: m.scan_status, virus_name: m.virus_name,
                                                  spam_score: m.spam_score, spam_threshold: m.spam_threshold,
                                                  spam_action: m.spam_action)
                # Clients without MOVE emulate it as COPY + \Deleted +
                # EXPUNGE, so a COPY across the Junk boundary is the same
                # verdict a MOVE is (JunkFeedback decides which).
                MailOnRails::JunkFeedback.filed(copied, from: source, to: dest, source: "imap")
                src_uids << m.uid
                dest_uids << copied.uid
              end
            end
          rescue EmailMessage::OverQuota => e
            next { error: e.message, code: :overquota }
          end
          { uid_validity: dest.uid_validity, src_uids: src_uids, dest_uids: dest_uids }
        end
      end

      # GETQUOTA/GETQUOTAROOT (RFC 2087/9208): the account's storage usage
      # and cap. limit_bytes nil = no quota configured.
      def quota(account_id)
        for_account(account_id) do
          account = EmailAccount.find(account_id)
          { used_bytes: account.used_bytes, limit_bytes: account.quota_bytes }
        end
      end

      # QRESYNC: uids expunged after since_modseq. complete: false means
      # tombstone history was pruned past since_modseq; the fallback set
      # (every uid ever allocated but no longer present) is still correct,
      # just larger, because uids are never reused - so it is reported as
      # [lo, hi] gaps under :ranges, sized by the mailbox rather than by
      # uid_next (see Imap::Store.missing_uid_ranges).
      def expunged_since(mailbox_id, since_modseq)
        for_mailbox(mailbox_id) do
          mailbox = Mailbox.find(mailbox_id)
          if since_modseq >= mailbox.tombstone_floor
            uids = ExpungedMessage.where(mailbox_id: mailbox_id)
                                  .where("modseq > ?", since_modseq)
                                  .distinct.order(:uid).pluck(:uid)
            { uids: uids, complete: true }
          else
            present = EmailMessage.where(mailbox_id: mailbox_id).order(:uid).pluck(:uid)
            { ranges: MailOnRails::Imap::Store.missing_uid_ranges(present, mailbox.uid_next), complete: false }
          end
        end
      end

      # FROM/TO/SUBJECT search pushdown (see the store contract), from the
      # columns deliver_raw extracts at delivery: substring, case-
      # insensitive, every word of a multi-word query required (the
      # like_search semantics TEXT/BODY already accept on non-PostgreSQL
      # adapters). The address columns hold addresses, not display names,
      # so FROM/TO match the address part - the trade-off that keeps a
      # header search from shipping every raw message to the session.
      HEADER_SEARCH_COLUMNS = { "subject" => "subject", "from" => "from_address", "to" => "to_addresses" }.freeze

      def search_header(mailbox_id, field, query)
        column = HEADER_SEARCH_COLUMNS[field.to_s.downcase]
        return { uids: [] } unless column

        search(mailbox_id) do |messages|
          { uids: messages.merge(EmailMessage.like_search(query, columns: [ column ])).order(:uid).pluck(:uid) }
        end
      end

      # TEXT/BODY search pushdown (see the store contract), instead of
      # shipping every raw message to the IMAP session for a substring
      # scan. On PostgreSQL it matches against the GIN-indexed tsvector
      # over subject/from/to/body_text - word-level matching (the
      # Dovecot-style FTS trade-off the contract allows): whole words
      # always hit, mid-word substrings may not. Other adapters use
      # EmailMessage.like_search, whose substring matching is strictly
      # more generous - also allowed.
      #
      # Scope "body" on PostgreSQL: the index covers headers and body
      # together, so its matches are candidates, and each is re-checked
      # against the body text alone (body_matches). The re-check used to
      # build a second tsvector from body_text for every candidate, 14 ms
      # of database CPU per text-heavy message: a common word made one
      # key cost seconds, and a command could hold sixteen (audit
      # 2026-12-22 M13). It is now a substring test, and only of the
      # newest BODY_RECHECK_MAX candidates. In a mailbox where the words
      # appear in more messages than that, the older candidates are
      # reported without the re-check: for those the search reads as TEXT
      # does, and may list a message that has the words in its subject or
      # addresses and not in its body. It never leaves a match out.
      def search_text(mailbox_id, query, scope)
        query = query.to_s.dup.force_encoding(Encoding::UTF_8).scrub
        search(mailbox_id) do |messages|
          unless MailOnRails::AdapterSupport.postgresql?
            columns = scope.to_s == "body" ? %w[body_text] : %w[subject from_address to_addresses body_text]
            next { uids: messages.merge(EmailMessage.like_search(query, columns: columns)).order(:uid).pluck(:uid) }
          end

          indexed = messages.where("search_vector @@ plainto_tsquery('simple', ?)", query)
          next { uids: indexed.order(:uid).pluck(:uid) } unless scope.to_s == "body"

          candidates = indexed.order(uid: :desc).pluck(:uid)
          newest = candidates.first(BODY_RECHECK_MAX)
          { uids: (body_matches(messages.where(uid: newest), query) + candidates.drop(BODY_RECHECK_MAX)).sort }
        end
      end

      # Columns search_meta reads; the datetime ones take an epoch-second
      # Range that is widened to Time so the adapter compares timestamps.
      META_SEARCH_COLUMNS = {
        "size" => :size, "internal_date" => :internal_date, "saved_date" => :created_at,
        "email_id" => :email_object_id, "thread_id" => :thread_id
      }.freeze
      META_TIME_COLUMNS = %i[internal_date created_at].freeze

      # Size/date/id search pushdown (see the store contract): one indexed
      # query instead of the session paging every message's metadata to
      # compare a column itself. +value+ is an integer Range (bytes, or
      # epoch seconds, either end open) or an exact id string.
      def search_meta(mailbox_id, field, value)
        column = META_SEARCH_COLUMNS[field.to_s]
        return { uids: [] } unless column

        search(mailbox_id) do |messages|
          if value.is_a?(Range) && META_TIME_COLUMNS.include?(column)
            value = Range.new(value.begin && Time.zone.at(value.begin), value.end && Time.zone.at(value.end),
                              value.exclude_end?)
          end
          { uids: messages.where(column => value).order(:uid).pluck(:uid) }
        end
      end

      # RFC 6851 MOVE as one transaction: copy into the destination and
      # remove the source rows together, so a failure leaves the message
      # in exactly one mailbox. The source rows are locked as they are
      # loaded, so a second session moving (or expunging) the same
      # messages waits and then finds them gone; a message that vanishes
      # all the same (an adapter without row locks) is skipped, not an
      # error for the rest of the move.
      def move(mailbox_id, uids, dest_name)
        for_mailbox(mailbox_id) do
          source = Mailbox.find(mailbox_id)
          dest = find_visible_mailbox(source.email_account, dest_name)
          next { error: "no such mailbox", code: :notfound } unless dest

          src_uids = []
          dest_uids = []
          EmailMessage.transaction do
            each_message_batch(mailbox_id, uids, lock: true) do |m|
              # Same bytes, same verdicts - no rescan on move (see move_to!,
              # which also records a move across the Junk boundary as the
              # user's spam verdict).
              copied = begin
                m.move_to!(dest, source: "imap")
              rescue ActiveRecord::RecordNotFound
                next
              end
              src_uids << m.uid
              dest_uids << copied.uid
            end
          end
          { uid_validity: dest.uid_validity, src_uids: src_uids, dest_uids: dest_uids }
        end
      end

      private

      # A store call on behalf of an account, or of the account a mailbox
      # belongs to: db, inside one of the account's ACCOUNT_STORE_CALLS
      # slots. A mailbox no session of this process has selected (the
      # sessions always select first) is its own key.
      def for_account(account_id, &block)
        ACCOUNT_SLOTS.hold([ :account, account_id ]) { db(&block) }
      end

      def for_mailbox(mailbox_id, &block)
        account_id = MAILBOX_ACCOUNTS[mailbox_id]
        ACCOUNT_SLOTS.hold(account_id ? [ :account, account_id ] : [ :mailbox, mailbox_id ]) { db(&block) }
      end

      def snapshot(account_id, mailbox)
        MAILBOX_ACCOUNTS[mailbox.id] = account_id
        {
          mailbox_id: mailbox.id,
          name: mailbox.name,
          mailbox_object_id: mailbox_object_id(mailbox),
          uid_validity: mailbox.uid_validity,
          uid_next: mailbox.uid_next,
          highest_modseq: mailbox.highest_modseq,
          messages: mailbox.email_messages.order(:uid).pluck(:uid, :flags, :modseq)
        }
      end

      # One search call: yields the mailbox's messages as a relation and
      # returns the block's result, with every query in it held to
      # SEARCH_STATEMENT_TIMEOUT_MS. A query the database cancels for
      # running past it is { code: :limit } - the session's NO [LIMIT] -
      # and the connection goes back to the pool usable.
      def search(mailbox_id)
        for_mailbox(mailbox_id) do
          EmailMessage.with_connection do |connection|
            within_search_time(connection) { yield search_scope(mailbox_id, connection) }
          end
        rescue ActiveRecord::StatementInvalid => e
          raise unless search_timed_out?(e)

          log(:warn, "IMAP search of mailbox #{mailbox_id} cancelled after #{SEARCH_STATEMENT_TIMEOUT_MS} ms")
          { error: "search took too long", code: :limit }
        end
      end

      # The time bound, by adapter. PostgreSQL: statement_timeout, set
      # for one transaction so it can never outlive the call on a pooled
      # connection (a savepoint when the caller is in a transaction
      # already, so a cancelled query does not take that with it).
      # SQLite: the driver's own statement timer on this connection.
      # MySQL has no setting to scope like either and takes the bound as
      # a hint on the query itself (search_scope).
      def within_search_time(connection, &block)
        case connection.adapter_name
        when /postg/i
          EmailMessage.transaction(requires_new: true) do
            connection.execute("SET LOCAL statement_timeout = #{SEARCH_STATEMENT_TIMEOUT_MS}")
            yield
          end
        when /sqlite/i
          sqlite_search_time(connection.raw_connection, &block)
        else
          yield
        end
      end

      def sqlite_search_time(database)
        return yield unless database.respond_to?(:statement_timeout=)

        database.statement_timeout = SEARCH_STATEMENT_TIMEOUT_MS
        begin
          yield
        ensure
          database.statement_timeout = 0
        end
      end

      # MAX_EXECUTION_TIME is MySQL's per-SELECT bound in milliseconds;
      # MariaDB reads the hint as a comment and runs unbounded.
      def search_scope(mailbox_id, connection)
        messages = EmailMessage.where(mailbox_id: mailbox_id)
        return messages unless connection.adapter_name.match?(/mysql|trilogy/i)

        messages.optimizer_hints("MAX_EXECUTION_TIME(#{SEARCH_STATEMENT_TIMEOUT_MS})")
      end

      # PostgreSQL and MySQL have exception classes for a cancelled
      # statement; SQLite's interrupt arrives as a plain StatementInvalid.
      def search_timed_out?(error)
        error.is_a?(ActiveRecord::QueryCanceled) || error.is_a?(ActiveRecord::StatementTimeout) ||
          error.cause.class.name == "SQLite3::InterruptException"
      end

      # Of +candidates+ (messages the index matched for +query+), the
      # uids whose body text holds every word of it. A word is a run of
      # letters and digits, and the test is a case-insensitive substring:
      # anything the index matched on a word of the body passes, so no
      # match is lost, and a mid-word hit is the generosity the contract
      # allows. Both sides are folded by the database, as the index was.
      def body_matches(candidates, query)
        words = query.scan(/[[:alnum:]]+/).uniq.first(EmailMessage::SEARCH_TERMS_LIMIT)
        words.each do |word|
          pattern = "%#{EmailMessage.sanitize_sql_like(word, "!")}%"
          candidates = candidates.where("LOWER(body_text) LIKE LOWER(?) ESCAPE '!'", pattern)
        end
        candidates.pluck(:uid)
      end

      # Yields the mailbox's messages for +uids+ in uid order, as full
      # rows (COPY and MOVE need the bytes and every recorded verdict),
      # loading at most COPY_BATCH rows and COPY_BATCH_BYTES of message
      # (plus one message) per query: the sizes are read first, without
      # the bytes, and the batches cut from them. The uid list is sliced
      # in Ruby rather than find_each'd so the order stays by uid, not
      # primary key. lock: the rows are loaded FOR UPDATE (the caller is
      # in a transaction and is about to remove them).
      def each_message_batch(mailbox_id, uids, lock: false, &block)
        uids.sort.each_slice(COPY_BATCH) do |slice|
          sizes = EmailMessage.where(mailbox_id: mailbox_id, uid: slice).order(:uid).pluck(:uid, :size)
          byte_bounded_batches(sizes).each do |batch|
            rows = EmailMessage.where(mailbox_id: mailbox_id, uid: batch).order(:uid)
            (lock ? rows.lock : rows).each(&block)
          end
        end
      end

      # [[uid, size], ...] cut into uid lists of at most COPY_BATCH_BYTES
      # each (a single larger message is a batch of its own).
      def byte_bounded_batches(sizes)
        batches = []
        bytes = 0
        sizes.each do |uid, size|
          if batches.empty? || bytes + size.to_i > COPY_BATCH_BYTES
            batches << []
            bytes = 0
          end
          batches.last << uid
          bytes += size.to_i
        end
        batches
      end

      # Resolves a mailbox by name for IMAP, treating Quarantine as
      # nonexistent so it can never be SELECTed, STATUSed, APPENDed, or
      # used as a COPY/MOVE endpoint (see the class comment).
      def find_visible_mailbox(account, name)
        return nil if reserved_quarantine?(name)

        account.find_mailbox(name)
      end

      def reserved_quarantine?(name)
        name.to_s.casecmp?(Mailbox::QUARANTINE)
      end
    end
  end
end
