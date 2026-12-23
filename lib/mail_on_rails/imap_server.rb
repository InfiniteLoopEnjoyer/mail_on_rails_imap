# frozen_string_literal: true

require "strscan"
require "date"
require "time"
require "securerandom"
require "mail_on_rails/scram"
require "mail_on_rails/settings"
require "mail_on_rails/netserv/config"
require "mail_on_rails/netserv/server"
require "mail_on_rails/netserv/account_limiter"
require "mail_on_rails/netserv/bounded_reader"
require "mail_on_rails/imap/deadline_watch"
require "mail_on_rails/imap/session_helpers"
require "mail_on_rails/imap/utf7"
require "mail_on_rails/imap/version"
require "mail_on_rails/imap/mime"

module MailOnRails
  # IMAP4rev1 server (RFC 3501 subset), run on a thread by Imap::Daemon -
  # standalone in this repo's container via bin/server, or embedded in a
  # host process in development. Covers what real clients - iOS Mail in
  # particular - need: LOGIN/AUTHENTICATE, LIST/LSUB (with SPECIAL-USE and
  # CHILDREN attributes), SELECT/EXAMINE, STATUS, (UID) FETCH with section
  # fetches, (UID) STORE, (UID) SEARCH, (UID) COPY, (UID) MOVE, APPEND,
  # (UID) EXPUNGE, CLOSE, UNSELECT, NOOP, IDLE, CREATE/DELETE/RENAME,
  # NAMESPACE, ID; mailbox names use modified UTF-7 on the wire (Imap::Utf7).
  # Listens on a plaintext+STARTTLS port and an
  # implicit-TLS port; credentials are refused until the channel is
  # encrypted (LOGINDISABLED advertised in the clear).
  class ImapServer < Netserv::Server
    FLAGS = "\\Answered \\Flagged \\Deleted \\Seen \\Draft"
    MAX_LITERAL_BYTES = 30 * 1024 * 1024
    # Before authentication the only literals a client legitimately sends
    # are LOGIN arguments and an AUTHENTICATE initial response - a few
    # hundred bytes. Without a separate cap, one pre-auth LITERAL+ could
    # force the full MAX_LITERAL_BYTES read before any command dispatches.
    MAX_PREAUTH_LITERAL_BYTES = 8 * 1024
    # A single command may chain several literals (e.g. LOGIN with two
    # literal arguments, or a SEARCH with literal strings), but only a
    # handful legitimately. Bound both the number of literals and their
    # combined octets per command so a client can't accumulate unbounded
    # memory in read_command by streaming an endless run of tiny (often
    # LITERAL+) literals before a single command is ever dispatched.
    MAX_COMMAND_LITERALS = 256
    # The literal caps bound literal octets, not the command around them:
    # 256 empty literals, each followed by another full line, used to be a
    # 16 MiB command, every byte of it tokenized. A command's text - all
    # of its line fragments together, however literals split it - is held
    # to what a single line may be (MAX_LINE), and to a token count no
    # client approaches: the longest legitimate commands are one long
    # sequence set (a single token), a few dozen FETCH items or SEARCH
    # keys, or MAX_KEYWORDS flags.
    MAX_COMMAND_TOKENS = 1024
    # Before authentication a command is CAPABILITY, STARTTLS, ID (RFC 2971
    # allows 30 field/value pairs), LOGIN or AUTHENTICATE with a base64
    # response: a few hundred bytes, a handful of tokens, two literals at
    # most. Everything a stranger can make the server read and tokenize is
    # held to that scale.
    MAX_PREAUTH_COMMAND_BYTES = 8 * 1024
    MAX_PREAUTH_COMMAND_TOKENS = 128
    MAX_PREAUTH_LITERALS = 3
    # Guards against a maliciously deep SEARCH key (nested parens / NOT /
    # OR) recursing parse_search_key into a SystemStackError, which - not
    # being a StandardError - would escape the command handler and kill the
    # session thread. A legitimate search nests only a few levels.
    MAX_SEARCH_DEPTH = 64
    # A sequence set is resolved as sorted, merged intervals against the
    # snapshot; the parse itself is linear in the chunk count, so cap it -
    # no client sends hundreds of disjoint ranges, and a set that long is
    # an attempt to make every cover-check cost the mailbox size.
    MAX_SEQUENCE_CHUNKS = 512
    # Message-Id ancestry kept per message for THREAD=REFERENCES. RFC 5322
    # §3.6.4 lets an agent trim a References field; keeping the oldest and
    # newest ids preserves the root and the immediate parent, and bounds
    # the placeholder chain a crafted header can build.
    MAX_THREAD_REFERENCES = 64
    # SORT/THREAD base-subject extraction works on a prefix of the Subject:
    # a re:/fwd: chain longer than this carries no more threading signal,
    # and the strip must stay linear in the subject size.
    MAX_BASE_SUBJECT_BYTES = 1024
    # Mailbox names and hierarchy depth (M11): after UTF-7 decoding a name
    # could otherwise be as long as a literal, and CREATE a/b/c/... makes
    # every intermediate mailbox.
    MAX_MAILBOX_NAME_BYTES = 1024
    MAX_MAILBOX_DEPTH = 20
    # LIST/LSUB pattern bounds, checked before the Regexp is compiled:
    # Regexp.timeout does not cover compile time, and a pattern of a
    # million "%" costs seconds there alone.
    MAX_LIST_PATTERN_BYTES = 1024
    MAX_LIST_WILDCARDS = 16
    # Keyword flags are atoms (RFC 3501 §9): 7-bit printable, none of the
    # atom-specials, and short; they are echoed in FETCH responses.
    MAX_KEYWORD_BYTES = 255
    # What one message may carry in keywords, in number and in bytes all
    # together: the model's own bounds (EmailMessage::MAX_KEYWORDS and
    # MAX_KEYWORD_BYTES in the core gem, which validates every writer;
    # this file loads without it, and the store suite checks the two
    # pairs agree). The count alone used to be 128, which at 255 bytes
    # each was 32 KiB of flags a message - held by every session that
    # selects the mailbox and re-read at every poll. Real keywords
    # ($Forwarded, $MDNSent, NonJunk, $label1) are a handful of short
    # words. System flags do not count.
    MAX_KEYWORDS = 32
    MAX_MESSAGE_KEYWORD_BYTES = 1024
    # Mailboxes per account. Every LIST walks them all and CREATE a/b/c
    # makes each level; heavy real accounts have a few hundred folders.
    MAX_MAILBOXES = 1000
    # FETCH data items per command, after duplicates are dropped. Clients
    # ask for a handful (iOS: eight; a per-part body download: two per
    # part); each item is evaluated per message.
    MAX_FETCH_ITEMS = 64
    # A FETCH response is written out as it is built; literals at least
    # this large go to the socket on their own instead of through the
    # response buffer, so one message's response never holds more than one
    # large item.
    FETCH_DIRECT_WRITE_BYTES = 64 * 1024
    # SEARCH keys per command (every key, NOT/OR and parenthesized group
    # counts). Mail clients send a handful; a search built from a user's
    # filter rules, a few dozen. Each key is evaluated per message.
    MAX_SEARCH_KEYS = 128
    # ...and of those, the distinct keys the store answers (TEXT, BODY,
    # FROM/TO/SUBJECT, sizes, dates, ids). Each is a database query of
    # its own, bounded in time by the store but not free: a command of
    # 128 different BODY words was 128 scans (audit 2026-12-22 M13). A
    # client's search box sends one to four such keys; a repeated key
    # still counts once.
    MAX_SEARCH_STORE_KEYS = 16
    # ...and the distinct keys answered from the raw message (HEADER
    # <field>, CC/BCC, SENT*, punctuation-only TEXT/BODY). Each is
    # evaluated against every message's bytes, so the work is keys times
    # the MAX_SEARCH_RAW_BYTES budget; a message is parsed once for all
    # of them, so a key costs a comparison, not a parse, and
    # MAX_SEARCH_SECONDS bounds the whole pass. Sized for the chains
    # clients do send: a few dozen OR HEADER Message-ID terms to find a
    # set of messages by id.
    MAX_SEARCH_RAW_KEYS = 64
    # Wall-clock time one SEARCH/SORT/THREAD may spend on its messages,
    # checked as each is evaluated; past it the command fails with NO
    # [LIMIT]. The work runs on this process's one interpreter lock, so
    # a long search is every other session's latency. Ten seconds is far
    # beyond a search of an ordinary mailbox on the raw path (megabytes
    # a second) and bounds what the other budgets leave.
    MAX_SEARCH_SECONDS = 10
    # A SEARCH string argument (a header name or value, a TEXT/BODY
    # phrase, an object id). Nobody types a kilobyte into a search box;
    # a megabyte literal here reached the database's query parser.
    MAX_SEARCH_STRING_BYTES = 1024
    # Ancestor-walk steps one THREAD=REFERENCES may spend on loop checks.
    # A mailbox of ordinary conversations costs a few steps per message;
    # only References chains crafted to build one very deep placeholder
    # tree approach this, and past it further links are simply not made.
    MAX_THREAD_LINK_STEPS = 10_000_000
    # Store calls per command are bounded: metadata for up to
    # FETCH_META_BATCH messages at a time, raw bytes for at most
    # FETCH_RAW_BATCH messages or FETCH_RAW_BATCH_BYTES per call (sizes come
    # from the metadata pass, so a batch never holds more than that plus
    # one message). Responses stream out per batch, in mailbox order.
    FETCH_META_BATCH = 500
    FETCH_RAW_BATCH = 50
    FETCH_RAW_BATCH_BYTES = 32 * 1024 * 1024
    # Raw work one SEARCH/SORT/THREAD may do for keys the store can't
    # answer (HEADER <field>, CC/BCC, SENT*, punctuation-only TEXT): past
    # either bound the command fails with NO [LIMIT] rather than parsing
    # the whole mailbox.
    MAX_SEARCH_RAW_MESSAGES = 10_000
    MAX_SEARCH_RAW_BYTES = 256 * 1024 * 1024
    # Inactivity allowed before authentication. The configured session
    # timeout is sized for authenticated clients (IDLE reissues every ~29
    # min); a peer that has connected but not logged in gets far less, so
    # a connection flood can't park sockets for half an hour each.
    PREAUTH_TIMEOUT = 120
    # Absolute time from the greeting to a successful login. The
    # inactivity timeout alone is reset by any byte, so NOOP every 100 s
    # (or a command trickled a byte at a time) used to hold a connection
    # slot for the whole session lifetime without ever logging in. A real
    # client authenticates within seconds of connecting; one that prompts
    # its user for the password while connected reconnects when it has it.
    PREAUTH_DEADLINE = 120
    # Commands and protocol errors allowed before authentication. A login
    # is CAPABILITY, perhaps STARTTLS and ID, and up to MAX_AUTH_ATTEMPTS
    # attempts; nothing legitimate sends dozens of commands, or a run of
    # unparseable ones, to a server it has not logged in to.
    MAX_PREAUTH_COMMANDS = 40
    MAX_PREAUTH_ERRORS = 10
    # How long a session logged in to a canary (honeypot) account may
    # last. Long enough to watch what the intruder reaches for; short
    # enough that a guessed canary is not a day-long authenticated session.
    HONEYPOT_SESSION_SECONDS = 300
    # Outbound lines are logged (transcript, trace) for protocol flow
    # only: literals are replaced by their size and the line cut here.
    MAX_LOGGED_REPLY_BYTES = 1024
    # Base capabilities; STARTTLS/LOGINDISABLED/AUTH are appended per-state.
    # APPENDLIMIT=<n> (RFC 7889) advertises one upload limit for every
    # mailbox - the same cap the literal reader enforces.
    # Interpolation defeats the frozen_string_literal magic comment, so
    # freeze explicitly.
    BASE_CAPABILITIES = "IMAP4rev1 UIDPLUS LITERAL+ IDLE MOVE UNSELECT NAMESPACE SPECIAL-USE CHILDREN ESEARCH WITHIN CONDSTORE ENABLE QRESYNC ID LIST-STATUS STATUS=SIZE SEARCHRES OBJECTID SAVEDATE PREVIEW REPLACE SORT THREAD=ORDEREDSUBJECT THREAD=REFERENCES APPENDLIMIT=#{MAX_LITERAL_BYTES}".freeze
    # Cap on a single (non-literal) command line, so a client can't exhaust
    # memory by sending endless bytes with no CRLF. Bulk data uses {n} IMAP
    # literals, which are bounded separately by MAX_LITERAL_BYTES. Boot-only:
    # it sizes read buffers.
    MAX_LINE = Settings.static(:imap_max_line)
    MAX_AUTH_ATTEMPTS = 3
    # Absolute per-connection lifetime (Netserv::Server's reaper), the same
    # slowloris backstop SMTP has. IMAP IDLE is legitimately long-lived
    # (re-issued at most ~every 29 min), so the default cap is generous -
    # 24h, which clients ride out with a transparent reconnect - but
    # finite: a hijacked TCP session or a forgotten client must not stay
    # authenticated for weeks. 0 disables for deployments that need
    # unbounded IDLE. Boot-only: frozen into the listener specs and sizes
    # the reaper sweep.
    SESSION_LIFETIME = Settings.static(:imap_session_seconds)

    # Accept-side anti-abuse limits (see Netserv::Server), mirroring the
    # SMTP server's set: process-wide and per-IP concurrent caps, a lockout
    # after repeated failed LOGIN/AUTHENTICATE attempts (which otherwise
    # cost a bcrypt check each, MAX_AUTH_ATTEMPTS per connection, fresh on
    # every reconnect), and a sliding-window connection rate answered with
    # a pre-greeting tarpit. 0 disables any of them.
    #
    # Read through the settings schema per check, so an admin's change
    # applies to the next connection without a restart. A constant defined
    # on a subclass still wins (the bespoke-test-server seam).
    def max_connections = tunable(:MAX_CONNECTIONS, ImapServer) { Settings[:imap_max_conn] }
    def max_connections_per_ip = tunable(:MAX_CONNECTIONS_PER_IP, ImapServer) { Settings[:imap_max_conn_per_ip] }
    def auth_lockout_failures = tunable(:AUTH_LOCKOUT_FAILURES, ImapServer) { Settings[:imap_auth_lockout_failures] }
    def auth_lockout_seconds = tunable(:AUTH_LOCKOUT_SECONDS, ImapServer) { Settings[:imap_auth_lockout_seconds] }
    def conn_rate_limit = tunable(:CONN_RATE_LIMIT, ImapServer) { Settings[:imap_conn_rate] }
    def conn_rate_window = tunable(:CONN_RATE_WINDOW, ImapServer) { Settings[:imap_conn_rate_window] }

    private

    def protocol_name = "IMAP"

    def busy_line = "* BYE Too many connections"

    def locked_line = "* BYE Too many failed authentication attempts, try later"

    def listener_label(spec) = "#{spec[:port]}/#{spec[:tls]}"

    def session_class = Session


    # Splits a command line (with literals already inlined as separate
    # elements) into tokens: strings, :lparen and :rparen.
    #
    # It runs on every line a peer sends, before any state check, so it is
    # strictly one pass: each byte is scanned once. Lexing stops, with
    # #error set (the text of the BAD reply), at an unterminated quoted
    # string or past +max_tokens+; the tokens lexed so far stay available
    # (the tag, for the reply).
    class Lexer
      attr_reader :tokens, :error

      def initialize(parts, max_tokens: nil)
        @tokens = []
        @error = nil
        @max_tokens = max_tokens
        parts.each do |part|
          break if @error

          if part.is_a?(Array) # [:lit, data]
            push(part[1])
          else
            tokenize(part.chomp("\r\n").sub(/\{\d+\+?\}\z/, ""))
          end
        end
      end

      private

      def push(token)
        return @error = "Too many arguments" if @max_tokens && @tokens.size >= @max_tokens

        @tokens << token
      end

      def tokenize(str)
        s = StringScanner.new(str)
        # Set once a search for "]" has run off the end of the line: no
        # later atom on it can find one either, so none looks again.
        unclosed = false
        until s.eos? || @error
          if s.skip(/\s+/)
            next
          elsif s.skip(/\(/)
            push(:lparen)
          elsif s.skip(/\)/)
            push(:rparen)
          elsif s.check(/"/)
            # A quote that never closes used to be skipped one character
            # at a time, re-trying this match to the end of the line at
            # every later quote - quadratic in the line. It is a syntax
            # error; say so once.
            quoted = s.scan(/"(?:\\.|[^"\\])*"/) or return @error = "Unterminated quoted string"
            push(quoted[1..-2].gsub(/\\(.)/, '\1'))
          else
            atom = +s.scan(/[^\s()"]+/)
            # Bracketed fetch sections may contain spaces and parens:
            # BODY.PEEK[HEADER.FIELDS (DATE SUBJECT)]<0.2048>
            # The open-bracket depth is carried along rather than
            # recounted over the growing atom at every step.
            depth = atom.count("[") - atom.count("]")
            while depth.positive? && !unclosed
              more = s.scan(/[^\]]*\]/)
              if more
                depth += more.count("[") - 1
                atom << more
              else
                unclosed = true
              end
            end
            atom << s.scan(/<\d+(?:\.\d+)?>/).to_s
            push(atom)
          end
        end
      end
    end

    class Session
      include Imap::SessionHelpers
      include Netserv::HoneypotSession

      # Set by Server when per-IP auth throttling is active: a no-arg
      # callable invoked once per failed authentication attempt, and one
      # answering whether this peer's IP is currently locked out.
      attr_writer :on_auth_failure, :auth_locked

      # Set by Server before it asks idle_reason about a connection its
      # lifetime reaper closed: from in here a reaped socket looks like a
      # dropped one.
      attr_writer :reaped

      # Concurrent authenticated sessions per account, shared by every
      # session in the process (all listeners). The per-IP caps are blind
      # to one stolen password worked from many addresses, each under its
      # own per-IP allowance; this bounds the identity instead. Read
      # through the settings schema per login, so a change applies to the
      # next LOGIN without a restart.
      @account_sessions = Netserv::AccountLimiter.new(-> { Settings[:imap_max_sessions_per_account] })

      # Absolute per-session deadlines (see PREAUTH_DEADLINE and
      # HONEYPOT_SESSION_SECONDS), enforced for every session in the
      # process by one watcher thread.
      @deadlines = Imap::DeadlineWatch.new

      class << self
        attr_reader :account_sessions, :deadlines
      end

      def initialize(socket, store, spec, tls_ctx)
        @socket = socket
        @reader = Netserv::BoundedReader.new(socket)
        @store = store
        @spec = spec
        @tls_ctx = tls_ctx
        @tls = spec[:tls] == :implicit
        @trace = spec.fetch(:trace) { Settings[:imap_trace] }
        @trace_capture = spec.fetch(:trace_capture) { Settings[:imap_trace_capture] }
        @close_reason = nil
        @protocol_errors = 0
        @account_id = nil
        @account_session_key = nil
        @username = nil
        @idling = false
        @on_auth_failure = nil
        @auth_locked = nil
        @auth_attempts = 0
        @selected = nil
        @uids = []
        @flags = {}
        @modseqs = {}
        @highest_modseq = 1
        # Once a client uses any CONDSTORE-enabling construct (SELECT
        # (CONDSTORE), FETCH MODSEQ/CHANGEDSINCE, STORE UNCHANGEDSINCE,
        # SEARCH MODSEQ), MODSEQ rides along in FETCH responses (RFC 7162).
        @condstore = false
        # ENABLE QRESYNC switches expunge reporting from per-sequence
        # EXPUNGE lines to uid-based VANISHED responses (RFC 7162).
        @qresync = false
        @read_only = false
        @logout = false
        # SEARCHRES (RFC 5182): UIDs saved by SEARCH RETURN (SAVE),
        # referenced as "$" in later sequence sets and search keys.
        @saved_search = []
        @honeypot = false
        @honeypot_fired = false
        @honeypot_event_id = nil
        # How far the session got, for idle_reason.
        @commands_seen = 0
        @auth_tried = false
        # True once the store has ruled on a login (see auth_adjudicated!).
        @auth_adjudicated = false
        # True when one of the server's own bounds ended the session: the
        # read timeout, the STARTTLS handshake timeout, the pre-auth
        # deadline, or (@reaped) the lifetime reaper.
        @held = false
        @reaped = false
        @preauth_commands = 0
        # [user, creds] of a SCRAM exchange between the server-first
        # message and its verdict (see report_abandoned_scram).
        @scram_pending = nil
        # When the armed deadline (arm_deadline) falls due, monotonic.
        @deadline_at = nil
        # Set by an AUTHENTICATE that was answered without a continuation
        # (see stray_sasl_response?), and by sasl_challenge when one went out.
        @auth_refused = false
        @auth_challenged = false
      end

      # Honeypot hooks (Netserv::HoneypotSession). IMAP carries no HELO.
      def honeypot_protocol = "imap"
      def honeypot_username = @username
      def honeypot_helo = nil

      # Capabilities depend on connection state: advertise STARTTLS and
      # LOGINDISABLED until encrypted, then AUTH once it is safe to send
      # credentials.
      def capabilities
        caps = BASE_CAPABILITIES.dup
        # QUOTA needs a store that reports usage; the memory and Active
        # Record stores both do, but the capability stays honest either way.
        caps << " QUOTA QUOTA=RES-STORAGE" if @store.respond_to?(:quota)
        if @tls
          # SCRAM ahead of PLAIN: clients commonly pick the first listed
          # mechanism they support, and SCRAM keeps the password itself
          # off the wire even inside TLS. -PLUS only when this connection
          # can actually prove a binding (a real TLS socket).
          caps << " AUTH=SCRAM-SHA-256-PLUS" if Scram.channel_binding?(@socket)
          caps << " AUTH=SCRAM-SHA-256 AUTH=PLAIN SASL-IR"
        else
          caps << " STARTTLS" if @tls_ctx
          caps << " LOGINDISABLED"
        end
        caps
      end

      # Live-state snapshot for the ops UI (Server#connections). Read from
      # the web thread while the session thread runs, so plain values
      # only; a stale read costs nothing worse than a momentarily
      # out-of-date dashboard row.
      def live_info
        state = if @account_id.nil? then "pre-auth"
        elsif @idling then "IDLE #{@selected&.dig(:name)}".strip
        elsif @selected then "SELECT #{@selected[:name]}"
        else "authenticated"
        end
        { user: @username, state: state, tls: @tls }
      end

      # The shape of a session that did no mail work, nil for one that did
      # (or tried to) - read once by Server#report_closed for the store's
      # idle accounting (the idle_auto_ban setting). Kept out of live_info:
      # that feeds the ops picture, and a field that moves with every
      # command would make every command a dashboard write.
      #
      # Nothing in IMAP is open to a stranger, so the only work there is
      # is logging in - and trying counts: a failed or refused login is
      # auth_auto_ban's business, a honeypot hit protocol_auto_ban's. What
      # is left is the connection that read the greeting, or CAPABILITY,
      # perhaps the certificate, and went away.
      #
      # One exception to "trying counts" (audit 2026-12-22 M6): a login
      # command the store never ruled on - LOGIN before TLS is the usual
      # one, refused without a lookup - followed by sitting on the
      # connection until a bound of ours ended it. That cost one line and
      # no crypto, was nobody's ban to count, and a hundred of them held
      # every slot of the listener for the two minutes of the pre-auth
      # deadline, again and again. The peer that tries and then leaves is
      # still not idle. (The rule is the store contract's, under
      # record_closed_connection.)
      def idle_reason
        return nil if honeypot_fired? || @account_id || @auth_adjudicated
        return (@held || @reaped ? "held_after_login_attempt" : nil) if @auth_tried

        @commands_seen.zero? ? "silent" : "no_auth"
      end

      # The transcript to persist for this session, or nil - the same
      # rules as the SMTP session's (see SmtpServer::Session): opt-in
      # (imap_trace_capture), only abnormally ended sessions, never
      # honeypot sessions (their transcript lands in the HoneypotEvent).
      # The buffer is redacted at the tap (LOGIN/AUTHENTICATE arguments,
      # challenge responses) and literals never enter it. Called by
      # Server#report_closed on the dying connection thread.
      def transcript_capture
        return nil unless @trace_capture && !honeypot_fired?
        return nil unless (reason = capture_reason)

        text = honeypot_transcript.to_s
        { transcript: text, close_reason: reason } unless text.empty?
      end

      def run
        set_timeout(session_timeout)
        arm_deadline(@spec[:preauth_deadline] || PREAUTH_DEADLINE, "preauth_deadline") { @account_id.nil? }
        untagged "OK [CAPABILITY #{capabilities}] #{honeypot_banner || "IMAP server ready"}"
        until @logout
          parts = read_command
          break unless parts

          handle(parts)
        end
        # EOF without LOGOUT; capture_reason deliberately ignores a bare
        # eof (scanners and sloppy clients produce them constantly), but
        # a session that also tripped errors keeps its dialogue.
        @close_reason = "eof" unless @logout
      rescue IO::TimeoutError
        # Idle far past the command timeout without a LOGOUT - the client
        # was abandoned rather than closed. One line per half-hour of dead
        # connection is cheap; silence would hide a client that never got
        # a reply it was waiting for.
        @close_reason = "timeout"
        @held = true
        @store.log(:info, "IMAP session idle timeout#{@username && " for #{@username}"} (#{peer_ip})")
      rescue IOError, SystemCallError, OpenSSL::SSL::SSLError => e
        # The peer vanished mid-session. Routine for mobile clients, so
        # :info - but never silent, or a reply lost in flight (and the
        # client-side resync it forces) leaves no server-side witness.
        # read_line pre-sets "protocol_abuse" before its over-length
        # abort; anything else here is the peer (or its network) going
        # away.
        @close_reason ||= "connection_lost"
        @store.log(:info, "IMAP connection lost#{@username && " for #{@username}"}: #{e.class}: #{e.message} (#{peer_ip})")
      rescue StandardError => e
        @close_reason = "session_error"
        @store.log(:error, "IMAP session error: #{e.class}: #{e.message} #{e.backtrace&.first}")
      ensure
        self.class.deadlines.disarm(self)
        scram_abandoned_at_close
        release_account_session
        begin
          @socket.close
        rescue StandardError
          nil
        end
      end

      private

      # Ends the session +seconds+ from now, whatever it is doing, unless
      # +still_due+ answers false by then: the watcher closes the raw
      # socket, which raises in this thread's blocked read (the mechanism
      # the server's lifetime reaper uses; no goodbye line - the session
      # may be mid-write). A deadline checked only between commands would
      # be outlasted by a single command trickled in a byte at a time.
      # One deadline per session; arming again replaces it.
      def arm_deadline(seconds, reason, &still_due)
        at = Process.clock_gettime(Process::CLOCK_MONOTONIC) + seconds
        @deadline_at = at
        self.class.deadlines.arm(self, at) do
          next unless still_due.call

          @close_reason ||= reason
          @held = true
          @store.log(:info, "IMAP closing connection: #{reason.tr("_", " ")} of #{seconds}s passed" \
                            "#{@username && " for #{@username}"} (#{peer_ip})")
          io_for(@socket).close
        end
      end

      # Why this session's transcript is worth keeping, or nil for a
      # session with nothing to diagnose (same policy as SMTP): a close
      # reason always wins; a cleanly closed session still qualifies when
      # the peer tripped protocol errors or failed every authentication
      # attempt. A bare EOF without LOGOUT stays nil deliberately.
      def capture_reason
        return @close_reason if @close_reason && @close_reason != "eof"
        return "protocol_errors" if @protocol_errors.positive?
        return "auth_failed" if @auth_attempts.positive? && @account_id.nil?

        nil
      end

      # Overridable via spec so tests can exercise the timeout close
      # reason without waiting out a real client's half hour. Short until
      # the session authenticates (PREAUTH_TIMEOUT), the configured value
      # after; re-applied by the login paths and by STARTTLS.
      def session_timeout
        full = @spec[:timeout] || 1800
        return full if @account_id

        [ @spec[:preauth_timeout] || PREAUTH_TIMEOUT, full ].min
      end

      def handshake_timeout
        @spec[:handshake_timeout] || Netserv::Server::HANDSHAKE_TIMEOUT
      end

      # What a STARTTLS handshake may take in all: the handshake
      # allowance, or what is left of the pre-auth deadline when that is
      # less (STARTTLS only happens before authentication, so that
      # deadline is always the one armed).
      def starttls_timeout
        left = @deadline_at && @deadline_at - Process.clock_gettime(Process::CLOCK_MONOTONIC)
        [ [ handshake_timeout, left ].compact.min, 0 ].max
      end

      # -- transport ---------------------------------------------------------

      # Reads one line, capped at MAX_LINE (far less before authentication).
      # Returns nil at EOF; aborts the session on an over-length line rather
      # than draining attacker bytes. Through the bounded reader: on a TLS
      # socket a bare gets applies its limit only once the terminator has
      # arrived, buffering without bound until then.
      def read_line(limit = line_limit)
        line = @reader.gets("\r\n", limit)
        return nil if line.nil?

        abort_oversize("Command line too long") if !line.end_with?("\r\n") && line.bytesize >= limit
        line
      end

      def line_limit
        @account_id ? MAX_LINE : [ MAX_PREAUTH_COMMAND_BYTES, MAX_LINE ].min
      end

      def abort_oversize(message)
        untagged "BAD #{message}"
        @close_reason = "protocol_abuse" # before the raise; run's rescue keeps it
        raise IOError, message.downcase
      end

      # Reads one command; IMAP literals ({n}\r\n) are read in full and kept
      # as [:lit, data] elements between the line fragments. Loops (rather
      # than recursing) past refused literals: Ruby has no tail-call
      # elimination, so a client streaming oversize literals must not grow
      # the session-thread stack per refusal.
      def read_command
        loop do
          parts = read_one_command
          return parts unless parts == :refused
        end
      end

      def read_one_command
        return nil if preauth_budget_spent?

        line = read_line
        return nil unless line

        parts = [ line ]
        literal_count = 0
        literal_octets = 0
        # The command's text across all of its fragments is held to one
        # line's worth (see MAX_COMMAND_TOKENS): the budget left after
        # each fragment is the next read's limit.
        text_budget = line_limit - line.bytesize
        while (m = parts.last.match(/\{(\d+)(\+)?\}\r\n\z/))
          size = m[1].to_i
          non_sync = !m[2].nil?
          literal_count += 1
          literal_octets += size
          # A single over-size literal, too many literals in one command, or
          # too many octets in aggregate: all refuse the same way, draining
          # any LITERAL+ payload so the stream stays framed.
          limit = @account_id ? MAX_LITERAL_BYTES : [ MAX_PREAUTH_LITERAL_BYTES, MAX_LITERAL_BYTES ].min
          max_literals = @account_id ? MAX_COMMAND_LITERALS : MAX_PREAUTH_LITERALS
          if size > limit || literal_count > max_literals ||
             literal_octets > limit
            # Except pre-auth LITERAL+: there the drain that keeps the
            # stream framed is itself the forced read being refused, so
            # hang up instead - nothing legitimate is lost, no real
            # client sends large literals before authenticating.
            if !@account_id && non_sync
              tagged echo_token(parts.first.split(" ", 2).first), "NO [TOOBIG] literal too large before authentication"
              untagged "BYE Goodbye"
              return nil
            end
            return refuse_literal(parts.first, size, non_sync: non_sync)
          end
          # In the clear the only command that carries a literal is a
          # LOGIN that will be refused anyway (PRIVACYREQUIRED). Answering
          # its synchronizing literal with a continuation would solicit
          # the credentials in cleartext first; withhold it and refuse
          # now, before the client has sent them.
          return refuse_cleartext_literal(parts.first) if tls_required? && !non_sync
          # A command whose grammar has no string in it takes no literal
          # either: "NOOP {30000000+}" was read into memory in full
          # before the BAD.
          if literal_count == 1 && literal_free_command?(line)
            return refuse_literal(line, size, non_sync: non_sync, reply: "BAD Command takes no literal")
          end

          @socket.write("+ OK\r\n") unless m[2] # synchronizing literal
          data = read_exact(size)
          return nil unless data

          parts << [ :lit, data ]
          abort_oversize("Command too long") unless text_budget.positive?
          nxt = read_line(text_budget)
          return nil unless nxt

          text_budget -= nxt.bytesize
          parts << nxt
        end
        parts
      end

      # True (after saying goodbye) once an unauthenticated peer has used
      # up its commands or its protocol errors. Counted per command read,
      # refused literals included.
      def preauth_budget_spent?
        return false if @account_id

        @preauth_commands += 1
        return false if @preauth_commands <= (@spec[:preauth_commands] || MAX_PREAUTH_COMMANDS) &&
                        @protocol_errors < (@spec[:preauth_errors] || MAX_PREAUTH_ERRORS)

        untagged "BYE Too many commands before authentication"
        @close_reason = "protocol_abuse"
        @logout = true
      end

      # Counts as a login attempt for idle_reason when the line names one
      # (a refused login is still a peer that tried).
      def refuse_cleartext_literal(first_line)
        @auth_tried = true if first_line.match?(/\A\s*\S+\s+(?:UID\s+)?"?(?:LOGIN|AUTHENTICATE)\b/i)
        @protocol_errors += 1
        tagged echo_token(first_line.split(" ", 2).first), "NO [PRIVACYREQUIRED] STARTTLS required before sending literals"
        :refused
      end

      def read_exact(size)
        data = +"".b
        while data.bytesize < size
          chunk = @reader.read(size - data.bytesize)
          return nil unless chunk

          data << chunk
        end
        data
      end

      # Refuses an over-size literal without desyncing the stream. For a
      # synchronizing literal the continuation is simply withheld - the
      # client never sends the octets. For LITERAL+ the client sends them
      # regardless, so they (and any further non-sync literals in the same
      # command) must be drained and discarded before the next command.
      # Returns :refused so read_command's loop moves on to the next
      # command, or nil at EOF.
      def refuse_literal(first_line, size, non_sync:, reply: "NO [TOOBIG] literal too large")
        tag = echo_token(first_line.split(" ", 2).first)
        while non_sync
          return nil unless discard_exact(size)

          line = read_line
          return nil unless line

          m = line.match(/\{(\d+)(\+)?\}\r\n\z/)
          break unless m

          size = m[1].to_i
          non_sync = !m[2].nil?
        end
        # RFC 7889/4469: over-limit uploads get the TOOBIG response code
        # so clients report "too large" instead of retrying. Before
        # authentication it spends error budget; afterwards it is a user
        # attaching too large a file, not a protocol error.
        @protocol_errors += 1 unless @account_id
        tagged tag, reply
        :refused
      end

      # Commands with no string argument anywhere in their grammar.
      LITERAL_FREE_COMMANDS = %w[CAPABILITY NOOP LOGOUT STARTTLS CHECK CLOSE UNSELECT EXPUNGE IDLE NAMESPACE].freeze

      def literal_free_command?(first_line)
        name = first_line[/\A\S+ +(?:UID +)?([A-Za-z]+)[ {]/i, 1]
        !name.nil? && LITERAL_FREE_COMMANDS.include?(name.upcase)
      end

      def discard_exact(size)
        remaining = size
        while remaining.positive?
          chunk = @reader.read([ remaining, 65_536 ].min)
          return false unless chunk

          remaining -= chunk.bytesize
        end
        true
      end

      def untagged(text)
        log_reply("* #{text}")
        @socket.write("* #{text}\r\n")
      end

      def tagged(tag, text)
        log_reply("#{tag} #{text}")
        @socket.write("#{tag} #{text}\r\n")
      end

      # What the transcript and the trace log keep of a reply: its
      # protocol shape. A literal is replaced by its size - the stored
      # transcript promises "no message content", and literals are where
      # ENVELOPE/BODYSTRUCTURE strings and LIST names with non-ASCII or
      # long values travel - and the line is cut short. (FETCH responses
      # do not come through here; see write_fetch_response.)
      def log_reply(line)
        line = omit_literals(line) if line.include?("}\r\n")
        log_reply_shape(line)
      end

      # +line+ already holds no literal data.
      def log_reply_shape(line)
        if line.bytesize > MAX_LOGGED_REPLY_BYTES
          line = "#{line.byteslice(0, MAX_LOGGED_REPLY_BYTES)}... (#{line.bytesize} bytes)"
        end
        honeypot_transcript.outbound(line)
        trace("=>", line)
      end

      # A reply's text contains CRLF only where a literal header ends
      # (anything else with a line break in it is sent as a literal), so
      # "{n}CRLF" outside literal data is always a real header; each
      # literal is skipped by its declared length, never scanned.
      def omit_literals(line)
        bytes = line.b
        out = +"".b
        pos = 0
        while (header = bytes.match(/\{(\d+)\}\r\n/n, pos))
          out << bytes.byteslice(pos, header.begin(0) - pos) << "{#{header[1]}}<omitted>"
          pos = header.end(0) + header[1].to_i
        end
        out << bytes.byteslice(pos..).to_s
      end

      # One traced protocol line, opt-in via imap_trace (resolved at session
      # start, like smtp_trace: new connections). FETCH responses embed whole
      # message literals, so lines are flattened and truncated - the trace is
      # for protocol flow, not message content. Logged at :info because that
      # is production's default log level and the setting is the opt-in.
      def trace(direction, line)
        return unless @trace

        # CR and LF each get their visible escape (as in the transcript):
        # a lone CR passed through would let a client line overwrite the
        # start of its own log line on a terminal.
        flat = line.b.gsub(/[\r\n]/n) { |byte| byte == "\r" ? '\r' : '\n' }
        flat = "#{flat[0, 400]}... (#{line.bytesize} bytes)" if flat.size > 400
        @store.log(:info, "IMAP #{direction} #{flat} (#{peer_ip})")
      end

      # A client token reflected in a BAD reply (an unknown FETCH item,
      # search key, STATUS attribute, ...). Any argument may arrive as a
      # literal, so the token can carry CR/LF and other control bytes that
      # would split the reply into forged response lines on the client's
      # own stream: it is reduced to printable ASCII and cut short first.
      ECHO_TOKEN_MAX = 64

      def echo_token(token)
        token.to_s.b.gsub(/[^\x20-\x7e]/n, "?")[0, ECHO_TOKEN_MAX]
      end

      # Same reduction for a username on a log line: SASL usernames are
      # base64-decoded client bytes, so "\n[mail_on_rails] ..." in one
      # would otherwise forge a log entry. Unbounded length is not a
      # concern for the log, but the reflected part is still cut short.
      def log_user(user)
        user = user.to_s
        return "(empty)" if user.empty?

        user.scrub.gsub(/[^[:graph:]]/, "?")[0, 80]
      end

      # Redacts credentials from a command line before it enters the
      # transcript or the trace log - the same no-password policy the SMTP
      # tracer keeps. LOGIN's user and password both go (parsing a
      # quoted/literal username safely is not worth the risk of leaking the
      # password beside it); AUTHENTICATE keeps its mechanism but drops any
      # initial response. Everything else is recorded verbatim - it is the
      # intel.
      #
      # Decided on the lexer's tokens, the same ones dispatch reads: a
      # pattern over the raw line disagreed with the lexer about what the
      # command was (a quoted "LOGIN", a quoted tag with a space in it, a
      # UID prefix), and each disagreement logged a password. +complete+ is
      # false when the lexer gave up part-way; a line it could not read to
      # the end is redacted if it so much as names a login command.
      def redact_command(raw, tokens, complete)
        tag, name, *rest = tokens.take(5)
        name = rest.shift if name.is_a?(String) && name.casecmp?("UID") && rest.first.is_a?(String)
        shown_tag = tag.is_a?(String) ? echo_token(tag) : "*"
        case name.is_a?(String) && name.upcase
        when "LOGIN"
          "#{shown_tag} LOGIN [redacted]"
        when "AUTHENTICATE"
          mechanism = rest.first.is_a?(String) ? echo_token(rest.first) : ""
          "#{shown_tag} AUTHENTICATE #{mechanism}#{" [redacted]" if rest.length > 1}".rstrip
        else
          return raw if complete && tag.is_a?(String) && name.is_a?(String)

          raw.match?(/LOGIN|AUTHENTICATE/i) ? "[redacted: unparsed line naming LOGIN or AUTHENTICATE]" : raw
        end
      end

      # True for the one line after an AUTHENTICATE that got no
      # continuation, when that line is nothing but base64.
      def stray_sasl_response?(raw)
        expected = @auth_refused
        @auth_refused = false
        expected && raw.match?(%r{\A[A-Za-z0-9+/]+={0,2}\z})
      end

      # One raw line, lexed and redacted (handle redacts the tokens it
      # already has).
      def redact_imap(line)
        lexer = Lexer.new([ line ])
        redact_command(line, lexer.tokens, lexer.error.nil?)
      end

      # -- dispatch ----------------------------------------------------------

      def handle(parts)
        @commands_seen += 1
        # The command line only (literals - message data - stay out of the
        # transcript). LOGIN/AUTHENTICATE arguments are redacted; a literal
        # password never reaches here anyway, it arrives as a [:lit, data] part.
        raw = parts.first.to_s.chomp
        # Only a stranger's lines are probes. Run against an authenticated
        # session the signatures match ordinary commands - "APPEND Drafts
        # () {310}" reads as shellshock - dropping the user's message and
        # recording a honeypot event against the user.
        probe = @account_id ? nil : Netserv::ProbeSignatures.detect(raw)
        lexer = Lexer.new(parts, max_tokens: @account_id ? MAX_COMMAND_TOKENS : MAX_PREAUTH_COMMAND_TOKENS)
        tokens = lexer.tokens
        redacted = redact_command(raw, tokens, lexer.error.nil?)
        # A client that sends its SASL response without waiting for the
        # continuation - after an AUTHENTICATE that was refused outright -
        # has just put a credential on what the server reads as a command
        # line. No command is one unbroken run of base64.
        redacted = "[redacted: base64 after a refused AUTHENTICATE]" if stray_sasl_response?(raw)
        honeypot_transcript.inbound(redacted)
        trace("<=", redacted)
        # Exploit-probe payloads, foreign protocols (HTTP at a mail port, a
        # TLS ClientHello on the plaintext port) and garbage bytes are
        # recognised and refused, never dispatched. Whether the source is
        # banned is HoneypotEvent#decide_response's call (observe-only
        # unless the protocol_auto_ban setting is on). The tag is echoed
        # only when it is printable ASCII - junk is not reflected.
        if probe
          trigger, signature = probe
          trigger_honeypot(trigger, signature: signature)
          return tagged(raw[/\A[\x21-\x7e]+/] || "*", "BAD Unknown command")
        end

        tag = tokens.shift
        name = tokens.shift
        if lexer.error
          @protocol_errors += 1
          return tagged(tag.is_a?(String) ? echo_token(tag) : "*", "BAD #{lexer.error}")
        end
        unless tag.is_a?(String) && name.is_a?(String)
          @protocol_errors += 1
          return untagged("BAD Empty command")
        end
        # The tag is echoed on every reply to this command; sent as a
        # literal it could carry CR/LF too (see echo_token).
        tag = echo_token(tag)

        uid_mode = false
        if name.casecmp?("UID") && tokens.first.is_a?(String)
          uid_mode = true
          name = tokens.shift
          # UID prefixes only the message commands; "UID LOGIN" is not a
          # second spelling of LOGIN.
          unless UID_COMMANDS.include?(name.upcase)
            @protocol_errors += 1
            return tagged(tag, "BAD UID is not valid with #{echo_token(name.upcase)}")
          end
        end

        dispatch(tag, name.upcase, tokens, uid_mode)
      rescue IOError, SystemCallError, IO::TimeoutError, OpenSSL::SSL::SSLError
        # Transport failures (including the over-length-line abort) are
        # session-fatal; only command-level errors get a BAD.
        raise
      rescue SequenceSetError => e
        @protocol_errors += 1
        tagged tag || "*", "BAD #{e.message}"
      rescue StandardError, SystemStackError => e
        # SystemStackError is not a StandardError: without naming it here a
        # handler recursing on hostile input (see MAX_SEARCH_DEPTH) would
        # escape to run's rescue and end the session instead of the command.
        @store.log(:error, "IMAP command error: #{e.class}: #{e.message} #{e.backtrace&.first}")
        tagged tag || "*", "BAD Internal error"
      end

      UID_COMMANDS = %w[FETCH STORE COPY MOVE SEARCH EXPUNGE SORT THREAD REPLACE].freeze

      # Commands whose grammar is the bare word. Trailing arguments are a
      # syntax error (as on Cyrus and Gmail) rather than ignored: "NOOP
      # <64 KiB of anything>" answered OK was a free way to spend the
      # server's time without tripping an error.
      BARE_COMMANDS = %w[CAPABILITY NOOP LOGOUT].freeze

      def dispatch(tag, name, args, uid_mode)
        if BARE_COMMANDS.include?(name) && args.any?
          @protocol_errors += 1
          return tagged(tag, "BAD #{name} takes no arguments")
        end

        return if @account_id && honeypot_refusal(tag, name)

        case name
        when "CAPABILITY"   then capability(tag)
        when "NOOP", "CHECK"
          resync
          tagged tag, "OK #{name} completed" unless @logout
        when "LOGOUT"       then untagged "BYE Logging out"; tagged tag, "OK LOGOUT completed"; @logout = true
        when "ID"           then id(tag)
        when "LOGIN"        then login(tag, args)
        when "AUTHENTICATE" then authenticate(tag, args)
        when "STARTTLS"     then starttls(tag)
        when "NAMESPACE"    then require_auth(tag) { namespace(tag) }
        when "ENABLE"       then require_auth(tag) { enable(tag, args) }
        when "LIST"         then require_auth(tag) { list(tag, args, verb: "LIST") }
        when "LSUB"         then require_auth(tag) { list(tag, args, verb: "LSUB") }
        when "SUBSCRIBE", "UNSUBSCRIBE" then require_auth(tag) { tagged tag, "OK #{name} completed" }
        when "CREATE"       then require_auth(tag) { create(tag, args) }
        when "DELETE"       then require_auth(tag) { delete(tag, args) }
        when "RENAME"       then require_auth(tag) { rename(tag, args) }
        when "STATUS"       then require_auth(tag) { status(tag, args) }
        when "SELECT"       then require_auth(tag) { select(tag, args, read_only: false) }
        when "EXAMINE"      then require_auth(tag) { select(tag, args, read_only: true) }
        when "APPEND"       then require_auth(tag) { append(tag, args) }
        when "REPLACE"      then require_selected(tag) { replace(tag, args, uid_mode) }
        when "CLOSE"        then require_selected(tag) { close(tag) }
        when "UNSELECT"     then require_selected(tag) { unselect(tag) }
        when "EXPUNGE"      then require_selected(tag) { expunge(tag, args, uid_mode) }
        when "FETCH"        then require_selected(tag) { fetch(tag, args, uid_mode) }
        when "STORE"        then require_selected(tag) { store(tag, args, uid_mode) }
        when "COPY"         then require_selected(tag) { copy(tag, args, uid_mode) }
        when "MOVE"         then require_selected(tag) { move(tag, args, uid_mode) }
        when "SEARCH"       then require_selected(tag) { search(tag, args, uid_mode) }
        when "SORT"         then require_selected(tag) { sort(tag, args, uid_mode) }
        when "THREAD"       then require_selected(tag) { thread(tag, args, uid_mode) }
        when "GETQUOTA", "GETQUOTAROOT", "SETQUOTA"
          return tagged(tag, "BAD Unknown command #{echo_token(name)}") unless @store.respond_to?(:quota)

          require_auth(tag) do
            case name
            when "GETQUOTA" then getquota(tag, args)
            when "GETQUOTAROOT" then getquotaroot(tag, args)
            else tagged tag, "NO [NOPERM] Quotas are administered in the web UI"
            end
          end
        when "IDLE"         then require_auth(tag) { idle(tag) }
        else
          @protocol_errors += 1
          tagged tag, "BAD Unknown command #{echo_token(name)}"
        end
      end

      def require_auth(tag)
        return tagged(tag, "NO Not authenticated") unless @account_id

        yield
      end

      def require_selected(tag)
        return tagged(tag, "NO No mailbox selected") unless @selected

        yield
      end

      # Maps a store error onto the IMAP response code (RFC 5530) the
      # client uses to distinguish "create the mailbox and retry" from
      # "free up space".
      def error_response_code(result)
        case result[:code]
        when :notfound then "[TRYCREATE] "
        when :overquota then "[OVERQUOTA] "
        when :unavailable then "[UNAVAILABLE] "
        when :cannot then "[CANNOT] "
        when :limit then "[LIMIT] "
        else ""
        end
      end

      # -- session commands --------------------------------------------------

      def capability(tag)
        untagged "CAPABILITY #{capabilities}"
        tagged tag, "OK CAPABILITY completed"
      end

      def starttls(tag)
        return tagged(tag, "NO TLS not available") unless @tls_ctx
        return tagged(tag, "NO TLS already active") if @tls

        tagged tag, "OK Begin TLS negotiation now"
        # Plaintext bytes pipelined behind STARTTLS must never be executed
        # as post-handshake commands (the CVE-2011-0411 class). They are
        # dropped here because the new SSLSocket reads the fd directly,
        # while anything read_line over-read sits in the old IO's buffer and
        # dies with it. Anything that gives the session a buffered reader
        # spanning the TLS swap reintroduces the injection - keep the
        # pre-TLS buffer unreachable from here on.
        #
        # The handshake runs under the accept-side HANDSHAKE_TIMEOUT (the
        # implicit-TLS listener's bound), not the session's: a peer that
        # sends STARTTLS and then nothing must not hold the thread for the
        # inactivity timeout. The bound is on the whole handshake (a
        # socket timeout alone is reset by every byte of a trickled
        # ClientHello) and never reaches past the pre-auth deadline.
        set_timeout(handshake_timeout)
        @socket = Netserv::Tls.accept(io_for(@socket), @tls_ctx, timeout: starttls_timeout)
        # A fresh reader for the TLS side (it holds no cleartext: on a
        # plain socket the bounded reader buffers nothing of its own).
        @reader = Netserv::BoundedReader.new(@socket)
        @tls = true
        set_timeout(session_timeout)
        # Discard pre-TLS session state; the client re-authenticates.
        release_account_session
        @account_id = nil
        @username = nil
        @selected = nil
      rescue OpenSSL::SSL::SSLError => e
        @store.log(:error, "IMAP STARTTLS failed: #{e.message}")
        raise IOError, "TLS handshake failed"
      end

      def tls_required?
        !@tls
      end

      def login(tag, args)
        @auth_tried = true # before any refusal: see idle_reason
        return tagged(tag, "NO [PRIVACYREQUIRED] STARTTLS required before LOGIN") if tls_required?
        return if reject_reauth(tag, "LOGIN")

        user, pass = args
        complete_login(tag, "LOGIN", user, pass)
      end

      # RFC 3501 §6.2: LOGIN/AUTHENTICATE are only valid in the not-
      # authenticated state. Beyond the letter of the spec this is an
      # isolation guard: complete_login only replaces @account_id, so a
      # second login would leave the *previous* account's @selected
      # mailbox_id in place and serve its mail to the new identity.
      def reject_reauth(tag, verb)
        return false unless @account_id

        tagged tag, "BAD #{verb} not permitted in authenticated state"
        true
      end

      def authenticate(tag, args)
        @auth_tried = true # before any refusal: see idle_reason
        @auth_challenged = false
        run_authenticate(tag, args)
      ensure
        @auth_refused = !@auth_challenged
      end

      def run_authenticate(tag, args)
        return tagged(tag, "NO [PRIVACYREQUIRED] STARTTLS required before AUTHENTICATE") if tls_required?
        return if reject_reauth(tag, "AUTHENTICATE")

        mechanism, initial = args
        case mechanism.to_s.upcase
        when "PLAIN" then authenticate_plain(tag, initial)
        when "SCRAM-SHA-256" then authenticate_scram(tag, initial)
        when "SCRAM-SHA-256-PLUS"
          if Scram.channel_binding?(@socket)
            authenticate_scram(tag, initial, plus: true)
          else
            tagged(tag, "NO Unsupported authentication mechanism")
          end
        else tagged(tag, "NO Unsupported authentication mechanism")
        end
      rescue Imap::SessionHelpers::InvalidBase64
        # Only base64 the *client* sent. Anything else that raises in here
        # is ours, and belongs in the generic handler's "BAD Internal
        # error" with a logged backtrace - not blamed on the client.
        @protocol_errors += 1
        tagged tag, "BAD Invalid base64"
      end

      def authenticate_plain(tag, initial)
        initial = sasl_challenge(tag, "") { return } if initial.nil?
        return if initial.nil?

        _authzid, user, pass = decode_sasl_plain(initial)
        complete_login(tag, "AUTHENTICATE", user, pass)
      end

      # Sends a SASL continuation and reads the client's base64 reply.
      # Yields (to abort the command) on connection loss; returns nil after
      # answering a "*" cancellation.
      def sasl_challenge(tag, data)
        # The server-first challenge carries SCRAM salt/iterations and the
        # client reply carries a credential proof - both are verifier material,
        # so the transcript keeps only placeholders (a "*" cancel is recorded).
        honeypot_transcript.outbound("+ [redacted]")
        @auth_challenged = true
        @socket.write("+ #{data}\r\n")
        line = read_line
        yield unless line

        text = line.chomp("\r\n")
        honeypot_transcript.inbound(text == "*" ? "*" : "[redacted]")
        return cancel_auth(tag) if text == "*"

        text
      end

      # A "*" cancellation still costs a per-connection attempt. Otherwise a
      # client could loop AUTHENTICATE/cancel without bound, and for SCRAM
      # each loop first drives a store credential lookup (line ordering in
      # authenticate_scram) that the throttle never sees - it only trips on
      # *recorded* failures. Counting the cancel here caps the loop at
      # MAX_AUTH_ATTEMPTS and hangs the connection up like a real failure.
      # A SCRAM exchange cancelled after its challenge is a failed login
      # besides (report_abandoned_scram).
      def cancel_auth(tag)
        report_abandoned_scram("cancelled")
        @auth_attempts += 1
        tagged tag, "BAD Authentication cancelled"
        disconnect_if_attempts_exhausted
        nil
      end

      # Server side of SCRAM-SHA-256 (RFC 5802/7677) and, over real TLS,
      # SCRAM-SHA-256-PLUS with tls-exporter / tls-server-end-point
      # channel binding (RFC 9266 / 5929). The store supplies only
      # verifier material (StoredKey/ServerKey) - the password itself
      # never travels on this path.
      def authenticate_scram(tag, initial, plus: false)
        client_first = initial || (sasl_challenge(tag, "") { return } or return)
        gs2, bare, cb_type, cb_declined = Scram.split_gs2(decode_base64(client_first))
        return tagged(tag, "BAD Malformed SCRAM message") if gs2.nil?

        cb_data = nil
        if plus
          # -PLUS is only ever dispatched with channel binding available;
          # the gs2 header must then name a type this connection can prove.
          return tagged(tag, "BAD Channel binding required for SCRAM-SHA-256-PLUS") unless cb_type

          cb_data = Scram.channel_binding_data(@socket, cb_type)
          return tagged(tag, "NO Unsupported channel binding type #{cb_type}") unless cb_data
        elsif cb_type
          message = Scram.channel_binding?(@socket) ? "NO Channel binding requires SCRAM-SHA-256-PLUS" : "NO Channel binding not supported"
          return tagged(tag, message)
        elsif cb_declined && Scram.channel_binding?(@socket)
          # RFC 5802 §6: "y" claims the server never advertised -PLUS.
          # This one does, so the claim can only mean the advertisement
          # was stripped - fail rather than complete a downgraded exchange.
          return tagged(tag, "NO Channel binding downgrade detected")
        end

        attrs = scram_attrs(bare)
        user = attrs["n"].to_s.gsub("=2C", ",").gsub("=3D", "=")
        cnonce = attrs["r"].to_s
        return tagged(tag, "BAD Malformed SCRAM message") if user.empty? || cnonce.empty?

        return if ip_lockout_refusal(tag, "AUTHENTICATE", user)

        creds = scram_lookup(user)
        return auth_throttled(tag, "AUTHENTICATE", user, creds[:retry_after]) if creds[:throttled]

        if creds[:error]
          # :notfound is a real credential miss (unknown account, or one
          # whose password predates SCRAM derivation); anything else is the
          # store being unreachable.
          return store_unavailable(tag, "AUTHENTICATE") unless creds[:code] == :notfound

          return scram_failure(tag, user)
        end

        nonce = cnonce + SecureRandom.alphanumeric(24)
        server_first = "r=#{nonce},s=#{creds[:salt_base64]},i=#{creds[:iterations]}"
        # From here until a verdict the exchange is pending: the peer
        # holds the salt and iteration count, and the store holds a
        # reservation nobody has accounted for yet.
        @scram_pending = [ user, creds ]
        reply = sasl_challenge(tag, [ server_first ].pack("m0")) { return } or return
        # Whatever this line holds, a verdict follows it: a proof that
        # verifies, or scram_failure for anything else.
        @scram_pending = nil

        # By now the store has looked the account up and the salt has
        # gone out: an undecodable reply ends a real attempt, and is
        # counted as one. Left to the BAD-base64 rescue it cost nothing,
        # so one connection could drive credential lookups without limit,
        # none of them recorded.
        begin
          client_final = decode_base64(reply)
          final_attrs = scram_attrs(client_final)
          proof = decode_base64(final_attrs["p"])
        rescue Imap::SessionHelpers::InvalidBase64
          return scram_failure(tag, user, creds, reply: "BAD Invalid base64")
        end
        without_proof = client_final[/\A(.*),p=[^,]*\z/m, 1].to_s
        auth_message = "#{bare},#{server_first},#{without_proof}"

        # Store-supplied, so deliberately not wrapped: a verifier that
        # won't decode is a server fault, not the client's bad base64.
        # c= carries gs2-header + raw cb data (RFC 5802 §5.1), so a bound
        # exchange only verifies against this TLS connection's own
        # binding - a MITM relaying the exchange has a different one.
        stored_key = creds[:stored_key_base64].unpack1("m0")
        unless final_attrs["r"] == nonce &&
               final_attrs["c"] == [ gs2.b + cb_data.to_s.b ].pack("m0") &&
               Scram.valid_proof?(stored_key, auth_message, proof)
          return scram_failure(tag, user, creds)
        end

        # The proof is the verdict: the exchange counted up front is
        # given back here, whatever becomes of the last round trip.
        scram_verified(creds)
        server_key = creds[:server_key_base64].unpack1("m0")
        verifier = "v=#{[ Scram.server_signature(server_key, auth_message) ].pack("m0")}"
        empty = sasl_challenge(tag, [ verifier ].pack("m0")) { return } or return
        return tagged(tag, "BAD Unexpected final client response") unless empty.empty?
        return if account_session_refusal(tag, creds[:account_id], creds[:email])

        authenticated(creds[:account_id], creds[:email])
        @store.log(:info, "IMAP login #{creds[:email]} (#{peer_ip}, SCRAM#{"-PLUS" if plus})")
        canary_login if creds[:honeypot]
        tagged tag, "OK [CAPABILITY #{capabilities}] AUTHENTICATE completed"
      end

      def scram_attrs(message)
        message.split(",").filter_map { |part| [ part[0], part[2..] ] if part[1] == "=" }.to_h
      end

      # A SCRAM attempt the daemon rejected on its own: the proof is checked
      # here against verifier material, so the store never sees the failure
      # and has to be told, or SCRAM would be an unthrottled way around the
      # LOGIN throttle.
      #
      # +creds+ carries the reservation when the lookup counted this
      # exchange up front; the store then logs it without counting twice.
      def scram_failure(tag, user, creds = nil, reply: nil)
        record_scram_failure(user, creds)
        auth_failure(tag, user, reply: reply)
      end

      def record_scram_failure(user, creds)
        auth_adjudicated!
        if (reservation = creds && creds[:reservation])
          @store.record_auth_failure(user.to_s, ip: throttle_ip, reservation: reservation)
        else
          @store.record_auth_failure(user.to_s, ip: throttle_ip)
        end
      end

      # The exchange got as far as server-first and no verdict followed:
      # the client sent "*", or the connection ended (audit 2026-12-22
      # M7). Until this was reported the lookup's reservation stayed
      # counted with no audit row and no auth_auto_ban behind it - a
      # wrong PLAIN password cost the guesser its address, and this cost
      # nothing. Reported exactly once (the store keeps no state about
      # the reservation, so the pending pair is dropped first) and
      # counted like a wrong proof. True when there was something to
      # report.
      def report_abandoned_scram(how)
        return false unless (pending = @scram_pending)

        @scram_pending = nil
        user, creds = pending
        record_scram_failure(user, creds)
        @on_auth_failure&.call
        @store.log(:warn, "IMAP auth failed for #{log_user(user)}: SCRAM exchange #{how} " \
                          "after the challenge (#{peer_ip})")
        true
      end

      # The teardown half, from run's ensure: EOF, a timeout, or a bound
      # closing the socket with the exchange still open. An attempt for
      # the transcript's sake (capture_reason); never raises into the
      # close.
      def scram_abandoned_at_close
        @auth_attempts += 1 if report_abandoned_scram("abandoned")
      rescue StandardError => e
        @store.log(:error, "IMAP abandoned SCRAM exchange not recorded: #{e.class}: #{e.message}")
      end

      # The store has given a verdict on a login from this session: an
      # authenticate result, or a failure or success this session
      # reported. Such a session is the auth accounting's business, never
      # the idle accounting's (see idle_reason).
      def auth_adjudicated!
        @auth_adjudicated = true
      end

      # The verifier lookup, counted as a failed attempt before any
      # material is handed out when the store can take it back
      # (record_auth_success): parallel exchanges then each see the
      # others in the throttle's budget instead of all passing the check
      # first, and one the client walks away from after the challenge
      # stays counted. A store without that method (the memory store)
      # is asked the old way.
      def scram_lookup(user)
        if @store.respond_to?(:record_auth_success)
          @store.scram_credentials(user, ip: throttle_ip, reserve: true)
        else
          @store.scram_credentials(user, ip: throttle_ip)
        end
      end

      def scram_verified(creds)
        return unless creds[:reservation]

        auth_adjudicated!
        @store.record_auth_success(creds[:email], reservation: creds[:reservation])
      end

      # Shared failed-auth accounting for LOGIN/AUTHENTICATE paths that
      # don't go through the store's password check. Reported to the
      # accept-side per-IP throttle before the reply is written, so a
      # lockout is in force by the time the client can react to the NO -
      # same ordering as the SMTP session. Store-throttled and store-error
      # outcomes never come through here: the credentials were not checked,
      # so they must not count toward the lockout.
      def auth_failure(tag, user, reply: nil)
        @auth_attempts += 1
        @on_auth_failure&.call
        @store.log(:warn, "IMAP auth failed for #{log_user(user)} (#{peer_ip}, attempt #{@auth_attempts}/#{MAX_AUTH_ATTEMPTS})")
        tagged tag, reply || "NO [AUTHENTICATIONFAILED] Invalid credentials"
        disconnect_if_attempts_exhausted
      end

      # The store is refusing attempts for this address or account (see the
      # contract's throttling section). Answered with UNAVAILABLE, not
      # AUTHENTICATIONFAILED: the credentials were never checked, and a
      # client told its password is wrong re-prompts the user for one that
      # is probably fine. It still burns a per-connection attempt, so a
      # throttled client is hung up on rather than left spinning.
      def auth_throttled(tag, verb, user, retry_after)
        @auth_attempts += 1
        @store.log(:warn, "IMAP #{verb} throttled for #{log_user(user)} " \
                          "(#{peer_ip}), #{retry_after}s remaining")
        tagged tag, "NO [UNAVAILABLE] Too many authentication failures, try again later"
        disconnect_if_attempts_exhausted
      end

      # The accept-side per-IP lockout, re-checked at each attempt: it is
      # otherwise enforced only on NEW connections, so sessions already
      # open when the IP locked would keep their full attempt budget -
      # each guess still costing a store credential check. Accounted like
      # auth_throttled (the credentials are never checked, so the lockout
      # is not extended, but the attempt burns per-connection budget so a
      # locked peer is hung up on rather than left spinning).
      def ip_lockout_refusal(tag, verb, user)
        return false unless @auth_locked&.call

        @auth_attempts += 1
        @store.log(:warn, "IMAP #{verb} refused for #{log_user(user)}: IP locked out (#{peer_ip})")
        tagged tag, "NO [UNAVAILABLE] Too many authentication failures, try again later"
        disconnect_if_attempts_exhausted
        true
      end

      def disconnect_if_attempts_exhausted
        return if @auth_attempts < MAX_AUTH_ATTEMPTS

        untagged "BYE Too many failed authentication attempts"
        @logout = true
      end

      # The address the throttle counts against. peer_ip degrades to "?"
      # when the socket can't answer; that is a log placeholder, not an
      # address, and must not become a throttle key of its own.
      def throttle_ip
        ip = peer_ip
        ip == "?" ? nil : ip
      end

      # Shared LOGIN/AUTHENTICATE outcome. Failed attempts are capped like
      # the SMTP server's: past MAX_AUTH_ATTEMPTS the connection is dropped,
      # so a single connection can't brute-force credentials (each attempt
      # costs a bcrypt check).
      def complete_login(tag, verb, user, pass)
        return if ip_lockout_refusal(tag, verb, user)

        result = @store.authenticate(user.to_s, pass.to_s, ip: throttle_ip)
        auth_adjudicated! unless result[:error]
        if result[:account_id]
          return if account_session_refusal(tag, result[:account_id], result[:email])

          authenticated(result[:account_id], result[:email])
          @store.log(:info, "IMAP login #{result[:email]} (#{peer_ip})")
          # A login against a canary can only be an attacker: record it and ban
          # the source, but let them in so we observe what they FETCH/SEARCH.
          canary_login if result[:honeypot]
          tagged tag, "OK [CAPABILITY #{capabilities}] #{verb} completed"
        elsif result[:throttled]
          auth_throttled(tag, verb, user, result[:retry_after])
        elsif result[:error]
          store_unavailable(tag, verb)
        else
          auth_failure(tag, user)
        end
      end

      # The session is now someone's: the pre-auth inactivity bound gives
      # way to the configured one, and the connect-to-auth deadline is met.
      def authenticated(account_id, email)
        @account_id = account_id
        @username = email
        self.class.deadlines.disarm(self)
        set_timeout(session_timeout)
      end

      # A canary exists to be guessed, so whoever holds this session is a
      # stranger with a valid login: they get to look, and nothing else.
      # Every mailbox opens read-only and every command that would write
      # is refused the way a locked or full account refuses it (see
      # honeypot_refusal) - so the session cannot store data, cannot file
      # mail into or out of Junk (which trains the server-wide spam
      # classifier), and cannot stay: it ends after
      # HONEYPOT_SESSION_SECONDS however busy it keeps itself.
      def canary_login
        honeypot_login!
        arm_deadline(@spec[:honeypot_session_seconds] || HONEYPOT_SESSION_SECONDS, "honeypot_session_limit") { true }
      end

      # The refusals a canary session gets for commands that would change
      # the account. Uploads meet a full quota and structural changes a
      # permission error - both things real servers say to real users, so
      # the account reads as restricted rather than as a trap. (STORE,
      # EXPUNGE and MOVE are answered by the read-only mailbox.)
      HONEYPOT_REFUSALS = {
        "APPEND" => "[OVERQUOTA] APPEND failed: quota exceeded",
        "COPY" => "[OVERQUOTA] COPY failed: quota exceeded",
        "CREATE" => "[NOPERM] CREATE failed: permission denied",
        "DELETE" => "[NOPERM] DELETE failed: permission denied",
        "RENAME" => "[NOPERM] RENAME failed: permission denied"
      }.freeze

      def honeypot_refusal(tag, name)
        return false unless honeypot? && HONEYPOT_REFUSALS.key?(name)

        tagged tag, "NO #{HONEYPOT_REFUSALS[name]}"
        true
      end

      # The credentials were right but the account already holds its full
      # allowance of sessions in this process: refuse this one without
      # counting it as an authentication failure (nothing was guessed).
      # RFC 5530 LIMIT tells the client it hit a server bound, not a
      # credential problem, so it retries rather than re-prompting. On
      # success the slot is held until the session ends (release_account_session).
      def account_session_refusal(tag, account_id, email)
        if self.class.account_sessions.acquire(account_id, limit: @spec[:max_sessions_per_account])
          @account_session_key = account_id
          return false
        end

        @store.log(:warn, "IMAP login refused for #{email}: too many simultaneous sessions (#{peer_ip})")
        tagged tag, "NO [LIMIT] Too many simultaneous sessions for this account"
        true
      end

      def release_account_session
        return unless @account_session_key

        self.class.account_sessions.release(@account_session_key)
        @account_session_key = nil
      end

      # A store error during authentication means the app is unreachable,
      # not that the credentials are wrong. Answer with a temporary failure
      # (RFC 5530 UNAVAILABLE) so clients keep the saved password and retry
      # quietly instead of re-prompting the user, and don't count it toward
      # MAX_AUTH_ATTEMPTS.
      def store_unavailable(tag, verb)
        @store.log(:warn, "#{verb} temporary failure (#{peer_ip}): store unreachable")
        tagged tag, "NO [UNAVAILABLE] Temporary server error, try again later"
      end

      def id(tag)
        if honeypot_banner
          untagged %(ID ("name" "#{honeypot_banner}"))
        else
          # NIL rather than name+version: the ID response is otherwise a
          # free fingerprint for scanners (RFC 2971 allows NIL).
          untagged "ID NIL"
        end
        tagged tag, "OK ID completed"
      end

      def namespace(tag)
        untagged %(NAMESPACE (("" "/")) NIL NIL)
        tagged tag, "OK NAMESPACE completed"
      end

      # RFC 5161. Only extensions that change server behavior are
      # enableable; QRESYNC implies CONDSTORE (RFC 7162).
      def enable(tag, args)
        requested = args.select { |a| a.is_a?(String) }.map(&:upcase)
        enabled = requested & %w[CONDSTORE QRESYNC]
        @condstore = true if enabled.any?
        @qresync = true if enabled.include?("QRESYNC")
        untagged "ENABLED#{enabled.empty? ? "" : " #{enabled.join(" ")}"}"
        tagged tag, "OK ENABLE completed"
      end

      # RFC 6154 well-known mailboxes, advertised via SPECIAL-USE
      # attributes so clients auto-map their folders.
      SPECIAL_USE = {
        "Sent" => "\\Sent", "Drafts" => "\\Drafts", "Trash" => "\\Trash", "Junk" => "\\Junk"
      }.freeze

      def list(tag, args, verb:)
        # RFC 5258 selection options before the reference. SPECIAL-USE is
        # the only one supported (RFC 6154 makes it mandatory with the
        # capability advertised): limit the listing to the special-use
        # mailboxes.
        special_only = false
        if verb == "LIST" && args.first == :lparen
          args.shift
          until args.first == :rparen
            option = args.shift
            unless option.is_a?(String) && option.casecmp?("SPECIAL-USE")
              return tagged(tag, "BAD Unknown LIST selection option #{echo_token(option)}")
            end

            special_only = true
          end
          args.shift
        end

        ref, pattern = args.shift(2)
        return tagged(tag, "BAD #{verb} expects 2 arguments") unless ref.is_a?(String) && pattern.is_a?(String)

        status_items = nil
        if args.first.is_a?(String) && args.first.casecmp?("RETURN")
          return tagged(tag, "BAD #{verb} does not take RETURN options") unless verb == "LIST"

          status_items = parse_list_return(args)
          return tagged(tag, "BAD #{status_items}") if status_items.is_a?(String)
        end

        if pattern.empty?
          untagged %(#{verb} (\\Noselect) "/" "")
        else
          full = ref.to_s + pattern
          return tagged(tag, "BAD #{verb} pattern too long") if full.bytesize > MAX_LIST_PATTERN_BYTES
          return tagged(tag, "BAD #{verb} pattern has too many wildcards") if full.count("*%") > MAX_LIST_WILDCARDS
          # As for any mailbox name (mailbox_name_arg): 8-bit bytes, sent
          # as a literal, cannot be compared with a decoded folder name.
          return tagged(tag, "BAD #{verb} pattern must be 7-bit (modified UTF-7)") unless full.ascii_only?

          regex = wildcard_regex(Imap::Utf7.decode(full))
          names = mailbox_names
          parents = parent_names(names)
          names.each do |name|
            next unless name.match?(regex)
            next if special_only && !SPECIAL_USE.key?(name)

            untagged %(#{verb} (#{list_attributes(name, parents)}) "/" #{Imap::Mime.quote(Imap::Utf7.encode(name))})
            emit_status(name, status_items) if status_items
          end
        end
        tagged tag, "OK #{verb} completed"
      end

      # Parses "RETURN (STATUS (attrs...))" (RFC 5819) off the LIST
      # argument list. Returns the STATUS attribute names, nil when the
      # RETURN list is empty, or a String error for a BAD reply - unknown
      # return options must be rejected, not ignored (RFC 5258 §3).
      # SPECIAL-USE (RFC 6154 §4, what iOS Mail sends) is accepted as a
      # no-op: list_attributes already puts the special-use flags on every
      # LIST response.
      def parse_list_return(args)
        args.shift # RETURN
        return "LIST RETURN expects an option list" unless args.shift == :lparen

        items = nil
        until args.first == :rparen
          option = args.shift
          return "LIST RETURN expects an option list" if option.nil?

          if option.is_a?(String) && option.casecmp?("SPECIAL-USE")
            next
          elsif option.is_a?(String) && option.casecmp?("STATUS") && args.first == :lparen
            args.shift
            items = []
            items << args.shift.to_s.upcase until args.first == :rparen || args.empty?
            args.shift
            return "STATUS expects at least one attribute" if items.empty?
            if (unknown = items.find { |i| !STATUS_ATTRS.include?(i) })
              return "Unknown STATUS attribute #{echo_token(unknown)}"
            end
          else
            return "Unknown LIST RETURN option #{echo_token(option)}"
          end
        end
        items
      end

      # parents: the Set every listed name's parent (see parent_names), so
      # the CHILDREN attribute is one lookup per line rather than a scan of
      # the whole mailbox list per line.
      def list_attributes(name, parents)
        attrs = [ parents.include?(name) ? "\\HasChildren" : "\\HasNoChildren" ]
        attrs << SPECIAL_USE[name] if SPECIAL_USE.key?(name)
        attrs.join(" ")
      end

      def parent_names(names)
        names.each_with_object(Set.new) do |name, parents|
          idx = name.rindex("/")
          parents << name[0...idx] if idx
        end
      end

      def mailbox_names
        result = @store.list_mailboxes(@account_id)
        names = result[:mailboxes] || []
        names.sort_by { |n| [ n == "INBOX" ? 0 : 1, n ] }
      end

      def wildcard_regex(pattern)
        parts = pattern.split(/([*%])/).map do |piece|
          case piece
          when "*" then ".*"
          when "%" then "[^/]*"
          else Regexp.escape(piece)
          end
        end
        Regexp.new("\\A#{parts.join}\\z", Regexp::IGNORECASE)
      end

      def create(tag, args)
        name = mailbox_name_arg(tag, args.first, "CREATE") or return

        # A trailing hierarchy separator only declares the intent to
        # create children under the name (RFC 3501 §6.3.3).
        name = name.chomp("/")
        existing = mailbox_names
        return if mailbox_limit_refusal(tag, "CREATE", name, existing, adding: existing.include?(name) ? 0 : 1)

        create_missing_parents(name, existing)
        result = @store.create_mailbox(@account_id, name)
        if result[:error]
          store_failure(tag, "CREATE", result, exists: "[ALREADYEXISTS] ")
        else
          # RFC 8474: the new mailbox's object id rides the tagged OK.
          code = result[:mailbox_object_id] ? "[MAILBOXID (#{result[:mailbox_object_id]})] " : ""
          tagged tag, "OK #{code}CREATE completed"
        end
      end

      # BAD for names no client should ever send (control characters);
      # a plain error string for structurally invalid hierarchy.
      def mailbox_name_error(name)
        return "BAD Mailbox name contains control characters" if name.match?(/[\x00-\x1f\x7f]/)
        return "invalid mailbox name" if name.start_with?("/") || name.include?("//")

        nil
      end

      # Shared gate for every command that takes a client-supplied mailbox
      # name: 7-bit on the wire, decoded from modified UTF-7, then the
      # same structural validation CREATE enforces - a name planted with
      # control bytes via the store or admin API must not be addressable
      # from any command. Replies and returns nil when the name is
      # unusable, else returns the decoded name.
      def mailbox_name_arg(tag, arg, command)
        unless arg.to_s.ascii_only?
          tagged tag, "BAD Mailbox name must be 7-bit (modified UTF-7)"
          return nil
        end
        # Sized before decoding as well: modified UTF-7 never shrinks by
        # more than half, so an encoded name past twice the cap can't
        # decode to a legal one and needn't be decoded at all.
        if arg.to_s.bytesize > MAX_MAILBOX_NAME_BYTES * 2
          tagged tag, "NO [CANNOT] #{command} failed: mailbox name too long"
          return nil
        end

        name = Imap::Utf7.decode(arg.to_s)
        if name.empty?
          tagged tag, "BAD #{command} expects a mailbox name"
          return nil
        end
        if (error = mailbox_name_error(name))
          tagged tag, error.start_with?("BAD") ? error : "NO #{command} failed: #{error}"
          return nil
        end
        if name.bytesize > MAX_MAILBOX_NAME_BYTES
          tagged tag, "NO [CANNOT] #{command} failed: mailbox name too long"
          return nil
        end
        if name.count("/") >= MAX_MAILBOX_DEPTH
          tagged tag, "NO [CANNOT] #{command} failed: mailbox hierarchy too deep"
          return nil
        end
        name
      end

      # Store errors reach the client only as the fixed RFC 5530 codes and
      # the store's own short reason for the codes it defines. Anything
      # else (:internal - an exception inside the store, whose text names
      # adapters, tables and SQL) is logged here with the command context
      # and answered with a fixed temporary failure.
      # :cannot is the store declining a mailbox name on rules of its own
      # (answered like the names the session declines itself).
      # :limit is the store holding a write to a bound of its own (the
      # keywords one message may carry).
      KNOWN_STORE_CODES = %i[notfound exists overquota infected unavailable cannot limit].freeze

      def store_failure(tag, verb, result, codes = {})
        unless KNOWN_STORE_CODES.include?(result[:code])
          @store.log(:error, "IMAP #{verb} failed in the store (#{peer_ip}): #{result[:error]}")
          return tagged(tag, "NO [UNAVAILABLE] #{verb} failed: temporary server error")
        end

        code = codes.fetch(result[:code]) { error_response_code(result) }
        tagged tag, "NO #{code}#{verb} failed: #{result[:error]}"
      end

      # RFC 3501 §6.3.3/§6.3.5: a name with hierarchy separators SHOULD
      # cause any missing superior names to be created too.
      def create_missing_parents(name, existing = mailbox_names)
        missing_parents(name, existing).each { |parent| @store.create_mailbox(@account_id, parent) }
      end

      # The superior names of +name+ that don't exist yet, outermost first.
      def missing_parents(name, existing)
        prefix = +""
        name.split("/")[0..-2].filter_map do |component|
          prefix << "/" unless prefix.empty?
          prefix << component
          prefix.dup unless existing.include?(prefix)
        end
      end

      # Refuses (RFC 5530 LIMIT) a command that would take the account
      # past MAX_MAILBOXES, counting the parents it would create and the
      # +adding+ mailboxes of its own. Accounts already past the cap keep
      # everything they have; they just can't add to it.
      def mailbox_limit_refusal(tag, verb, name, existing, adding:)
        added = missing_parents(name, existing).length + adding
        return false if added.zero? || existing.length + added <= MAX_MAILBOXES

        tagged tag, "NO [LIMIT] #{verb} failed: too many mailboxes"
        true
      end

      def delete(tag, args)
        name = mailbox_name_arg(tag, args.first, "DELETE") or return
        return tagged(tag, "NO Cannot delete INBOX") if name.casecmp?("INBOX")

        result = @store.delete_mailbox(@account_id, name)
        if result[:error]
          store_failure(tag, "DELETE", result, notfound: "[NONEXISTENT] ")
        else
          tagged tag, "OK DELETE completed"
        end
      end

      def rename(tag, args)
        from = mailbox_name_arg(tag, args.first, "RENAME") or return
        to = mailbox_name_arg(tag, args[1], "RENAME") or return
        return rename_inbox(tag, to) if from.casecmp?("INBOX")

        existing = mailbox_names
        return if mailbox_limit_refusal(tag, "RENAME", to, existing, adding: 0)

        create_missing_parents(to, existing)
        result = @store.rename_mailbox(@account_id, from, to)
        if result[:error]
          store_failure(tag, "RENAME", result, exists: "[ALREADYEXISTS] ", notfound: "[NONEXISTENT] ")
        else
          # The selected mailbox keeps its id across a rename; only the
          # name (used by resync) needs updating.
          if @selected && (@selected[:name] == from || @selected[:name].start_with?("#{from}/"))
            @selected[:name] = to + @selected[:name][from.length..]
          end
          tagged tag, "OK RENAME completed"
        end
      end

      # RFC 3501 §6.3.5: renaming INBOX is special - its messages move to
      # a newly created mailbox while INBOX itself (and any children)
      # remain in place. Sessions with INBOX selected learn about the
      # moved messages through their next resync.
      def rename_inbox(tag, to)
        existing = mailbox_names
        if to.casecmp?("INBOX") || existing.include?(to)
          return tagged(tag, "NO [ALREADYEXISTS] RENAME failed: mailbox exists")
        end
        return if mailbox_limit_refusal(tag, "RENAME", to, existing, adding: 1)

        create_missing_parents(to, existing)
        result = @store.create_mailbox(@account_id, to)
        return store_failure(tag, "RENAME", result, exists: "[ALREADYEXISTS] ") if result[:error]

        inbox = @store.select_mailbox(@account_id, "INBOX")
        uids = inbox[:messages].map(&:first)
        @store.move(inbox[:mailbox_id], uids, to) if uids.any?
        tagged tag, "OK RENAME completed"
      end

      STATUS_ATTRS = %w[MESSAGES RECENT UNSEEN UIDNEXT UIDVALIDITY HIGHESTMODSEQ SIZE APPENDLIMIT MAILBOXID].freeze

      def status(tag, args)
        name = mailbox_name_arg(tag, args.shift, "STATUS") or return
        # The attribute list is mandatory and non-empty per the grammar,
        # and unknown attributes are BAD, not silently skipped.
        return tagged(tag, "BAD STATUS expects a mailbox and attribute list") if args.first != :lparen

        items = args.select { |a| a.is_a?(String) }.map(&:upcase)
        return tagged(tag, "BAD STATUS expects at least one attribute") if items.empty?
        if (unknown = items.find { |i| !STATUS_ATTRS.include?(i) })
          return tagged(tag, "BAD Unknown STATUS attribute #{echo_token(unknown)}")
        end

        return tagged(tag, "NO [NONEXISTENT] STATUS failed: no such mailbox") unless emit_status(name, items)

        tagged tag, "OK STATUS completed"
      end

      # Sends the untagged STATUS line for +name+; false when the mailbox
      # doesn't exist. Shared between STATUS and LIST RETURN (STATUS ...)
      # (RFC 5819). STATUS (HIGHESTMODSEQ) in either form is a CONDSTORE
      # enabling command (RFC 7162 §3.1).
      def emit_status(name, items)
        @condstore = true if items.include?("HIGHESTMODSEQ")
        result = @store.status(@account_id, name)
        return false if result[:error]

        values = {
          "MESSAGES" => result[:messages],
          "RECENT" => 0,
          "UNSEEN" => result[:unseen],
          "UIDNEXT" => result[:uid_next],
          "UIDVALIDITY" => result[:uid_validity],
          "HIGHESTMODSEQ" => result[:highest_modseq] || 1,
          "SIZE" => result[:size] || 0,
          "APPENDLIMIT" => MAX_LITERAL_BYTES,
          "MAILBOXID" => "(#{result[:mailbox_object_id]})"
        }
        pairs = items.map { |i| "#{i} #{values[i]}" }
        untagged "STATUS #{Imap::Mime.quote(Imap::Utf7.encode(name))} (#{pairs.join(" ")})"
        true
      end

      def select(tag, args, read_only:)
        examine = read_only
        name = mailbox_name_arg(tag, args.first, examine ? "EXAMINE" : "SELECT") or return

        @condstore = true if args.any? { |a| a.is_a?(String) && a.casecmp?("CONDSTORE") }
        qresync = parse_qresync_param(args)
        return tagged(tag, "BAD #{qresync}") if qresync.is_a?(String)
        return tagged(tag, "BAD QRESYNC parameter requires ENABLE QRESYNC") if qresync && !@qresync

        was_selected = !@selected.nil?
        result = @store.select_mailbox(@account_id, name)
        if result[:error]
          @selected = nil
          return tagged(tag, "NO SELECT failed: no such mailbox")
        end

        # RFC 7162 §3.2.11: QRESYNC sessions are told the previous mailbox
        # is closed before any responses for the new one.
        untagged "OK [CLOSED] Previous mailbox closed" if was_selected && @qresync

        @selected = { mailbox_id: result[:mailbox_id], name: result[:name] }
        # A canary session never gets a writable mailbox (see canary_login).
        read_only ||= honeypot?
        @read_only = read_only
        # RFC 5182: a successful SELECT/EXAMINE resets the search result.
        @saved_search = []
        take_snapshot(result)

        untagged "FLAGS (#{FLAGS})"
        untagged "#{@uids.length} EXISTS"
        untagged "0 RECENT"
        if (first_unseen = @uids.index { |uid| !@flags[uid].include?("\\Seen") })
          untagged "OK [UNSEEN #{first_unseen + 1}] First unseen"
        end
        untagged "OK [PERMANENTFLAGS (#{FLAGS} \\*)] Flags permitted"
        untagged "OK [UIDVALIDITY #{result[:uid_validity]}] UIDs valid"
        untagged "OK [UIDNEXT #{result[:uid_next]}] Predicted next UID"
        untagged "OK [HIGHESTMODSEQ #{@highest_modseq}] Highest"
        untagged "OK [MAILBOXID (#{result[:mailbox_object_id]})] Ok" if result[:mailbox_object_id]
        qresync_catch_up(qresync, result) if qresync
        tagged tag, "OK [#{read_only ? "READ-ONLY" : "READ-WRITE"}] #{examine ? "EXAMINE" : "SELECT"} completed"
      end

      # Extracts "QRESYNC (uidvalidity modseq [known-uids [(seq-match)]])"
      # from the SELECT parameter list. Returns nil when absent, a params
      # hash when valid, or a String error message (for a BAD reply) when
      # malformed per the RFC 7162 grammar: both leading numbers nonzero,
      # no "*" anywhere, seq-match-data two equal-length sets.
      def parse_qresync_param(args)
        idx = args.index { |a| a.is_a?(String) && a.casecmp?("QRESYNC") }
        return nil unless idx
        return "Duplicate QRESYNC parameter" if args[(idx + 1)..].any? { |a| a.is_a?(String) && a.casecmp?("QRESYNC") }
        return "QRESYNC expects (uidvalidity modseq [known-uids [seq-match-data]])" unless args[idx + 1] == :lparen

        rest = args[(idx + 2)..]
        values = rest.take_while { |a| a != :rparen && a != :lparen }
        unless values[0].to_s.match?(/\A[1-9]\d*\z/) && values[1].to_s.match?(/\A[1-9]\d*\z/)
          return "QRESYNC uidvalidity and modseq must be nonzero numbers"
        end
        return "QRESYNC takes at most four arguments" if values.length > 3

        known = values[2]
        if known && !known.match?(/\A\d[\d,:]*\z/)
          return "QRESYNC known-uids must be a uid-set without *"
        end

        if (error = validate_seq_match_data(rest))
          return error
        end

        { uid_validity: values[0].to_i, modseq: values[1].to_i, known_uids: known }
      end

      # Syntax-checks the optional seq-match-data "(known-seqs known-uids)".
      # Its semantics are an optimization the server is free to ignore
      # (RFC 7162 §3.2.5.2), but malformed data must still be rejected.
      def validate_seq_match_data(rest)
        inner_at = rest.index(:lparen)
        return nil unless inner_at && inner_at < rest.index(:rparen).to_i

        inner = rest[(inner_at + 1)..].take_while { |a| a != :rparen }
        return "QRESYNC seq-match-data expects two sequence sets" unless inner.length == 2
        unless inner.all? { |s| s.is_a?(String) && s.match?(/\A\d[\d,:]*\z/) }
          return "QRESYNC seq-match-data sets cannot contain *"
        end

        sizes = inner.map { |s| parse_ranges(s, 0).sum(&:size) }
        return "QRESYNC seq-match-data sets must be the same length" unless sizes.first == sizes.last

        nil
      end

      # The QRESYNC fast-resync: VANISHED (EARLIER) for expunges the
      # client missed, then FLAGS catch-up for messages changed since its
      # last known modseq. Skipped entirely on a UIDVALIDITY mismatch -
      # the client must do a full resync then.
      def qresync_catch_up(qresync, result)
        return unless qresync[:uid_validity] == result[:uid_validity]

        known = qresync[:known_uids] && parse_ranges(qresync[:known_uids], result[:uid_next] - 1)
        vanished = vanished_ranges(@store.expunged_since(@selected[:mailbox_id], qresync[:modseq]))
        vanished = intersect_ranges(vanished, known) if known
        untagged "VANISHED (EARLIER) #{ranges_to_set(vanished)}" if vanished.any?

        @uids.each_with_index do |uid, idx|
          next unless (@modseqs[uid] || 1) > qresync[:modseq]
          next if known && !ranges_cover?(known, uid)

          untagged "#{idx + 1} FETCH (UID #{uid} FLAGS (#{@flags[uid].join(" ")}) MODSEQ (#{@modseqs[uid]}))"
        end
      end

      # Rows are [uid, flags, modseq]; modseq may be absent from a store
      # that predates CONDSTORE, in which case everything reads as 1.
      def take_snapshot(result)
        @uids = result[:messages].map(&:first)
        @flags = result[:messages].to_h { |uid, flags, _modseq| [ uid, flags ] }
        @modseqs = result[:messages].to_h { |uid, _flags, modseq| [ uid, modseq || 1 ] }
        @highest_modseq = result[:highest_modseq] || 1
      end

      def close(tag)
        @store.expunge(@selected[:mailbox_id]) unless @read_only
        drop_snapshot
        tagged tag, "OK CLOSE completed"
      end

      # RFC 3691: like CLOSE but without the implicit expunge.
      def unselect(tag)
        drop_snapshot
        tagged tag, "OK UNSELECT completed"
      end

      def drop_snapshot
        @selected = nil
        @uids = []
        @flags = {}
        @modseqs = {}
      end

      # Plain EXPUNGE removes every \Deleted message; UID EXPUNGE (UIDPLUS)
      # removes only \Deleted messages within the given set.
      def expunge(tag, args, uid_mode)
        return tagged(tag, "BAD EXPUNGE takes no arguments") if !uid_mode && args.any?
        return tagged(tag, "NO Mailbox is read-only") if @read_only

        uids = nil
        if uid_mode
          set = args.first
          return tagged(tag, "BAD UID EXPUNGE expects a sequence set") unless set.is_a?(String) && args.length == 1

          uids = resolve_set(set, true).map(&:last)
          return tagged(tag, "OK EXPUNGE completed") if uids.empty?
        end

        result = @store.expunge(@selected[:mailbox_id], uids)
        removed = result[:uids] || []
        report_removed(removed)
        @highest_modseq = result[:highest_modseq] if result[:highest_modseq]
        # RFC 7162 §3.2.7/§3.2.9: when something was expunged, the tagged
        # OK carries the updated HIGHESTMODSEQ (a MUST once QRESYNC is
        # enabled, optional but recommended for plain CONDSTORE).
        if @condstore && removed.any?
          tagged tag, "OK [HIGHESTMODSEQ #{@highest_modseq}] EXPUNGE completed"
        else
          tagged tag, "OK EXPUNGE completed"
        end
      end

      # Announces removals as either per-sequence EXPUNGE lines (highest
      # first, so earlier lines don't renumber later ones) or a single
      # uid-based VANISHED response once QRESYNC is enabled (RFC 7162).
      def report_removed(removed)
        return if removed.empty?

        if @qresync
          untagged "VANISHED #{compress_set(removed)}"
        else
          gone = removed.to_set
          @uids.each_with_index.to_a.reverse_each do |uid, idx|
            untagged "#{idx + 1} EXPUNGE" if gone.include?(uid)
          end
        end
        removed.each { |uid| @flags.delete(uid); @modseqs.delete(uid) }
        @uids -= removed
      end

      # -- message sets --------------------------------------------------------

      # A sequence set the server refuses to resolve (too many ranges); the
      # message becomes the tagged BAD.
      class SequenceSetError < StandardError; end

      # Parses an IMAP sequence set into ascending, disjoint Ranges ("*"
      # reads as +max+), so that resolving one costs the number of ranges
      # times a binary search - never ranges times mailbox size.
      def parse_ranges(set, max)
        chunks = set.to_s.split(",")
        raise SequenceSetError, "Sequence set has too many ranges" if chunks.length > MAX_SEQUENCE_CHUNKS

        ranges = chunks.map do |chunk|
          lo, hi = chunk.split(":", 2)
          lo = lo == "*" ? max : lo.to_i
          hi = hi.nil? ? lo : (hi == "*" ? max : hi.to_i)
          lo, hi = hi, lo if lo > hi
          (lo..hi)
        end
        merge_ranges(ranges)
      end

      # Sorts and coalesces overlapping/adjacent ranges.
      def merge_ranges(ranges)
        merged = []
        ranges.sort_by(&:begin).each do |r|
          last = merged.last
          if last && r.begin <= last.end + 1
            merged[-1] = (last.begin..r.end) if r.end > last.end
          else
            merged << r
          end
        end
        merged
      end

      # Ranges from an expunged_since result: precise answers list uids,
      # the tombstone-floor fallback lists [lo, hi] gaps (so a mailbox
      # with a large uid_next never materializes every missing uid).
      def vanished_ranges(result)
        return result[:ranges].map { |lo, hi| (lo..hi) } if result[:ranges]

        merge_ranges((result[:uids] || []).map { |uid| (uid..uid) })
      end

      # Intersection of two ascending, disjoint range lists.
      def intersect_ranges(a, b)
        out = []
        i = j = 0
        while i < a.length && j < b.length
          lo = [ a[i].begin, b[j].begin ].max
          hi = [ a[i].end, b[j].end ].min
          out << (lo..hi) if lo <= hi
          a[i].end < b[j].end ? i += 1 : j += 1
        end
        out
      end

      def ranges_cover?(ranges, value)
        r = ranges.bsearch { |range| range.end >= value }
        !r.nil? && r.begin <= value
      end

      def ranges_to_set(ranges)
        ranges.map { |r| r.begin == r.end ? r.begin.to_s : "#{r.begin}:#{r.end}" }.join(",")
      end

      # Resolves a sequence set against the snapshot: [[seq, uid], ...] in
      # mailbox order, each message once.
      def resolve_set(set, uid_mode)
        return [] if @uids.empty?

        # "$" is the whole sequence set (RFC 5182); expunged messages
        # drop out naturally because only current uids resolve.
        if set == "$"
          saved = @saved_search.to_set
          return @uids.each_with_index.filter_map { |uid, idx| [ idx + 1, uid ] if saved.include?(uid) }
        end

        ranges = parse_ranges(set, uid_mode ? @uids.last : @uids.length)
        result = []
        ranges.each do |r|
          if uid_mode
            # @uids is ascending: find the first uid in range, walk to the end.
            idx = @uids.bsearch_index { |uid| uid >= r.begin } or next
            while idx < @uids.length && @uids[idx] <= r.end
              result << [ idx + 1, @uids[idx] ]
              idx += 1
            end
          else
            ([ r.begin, 1 ].max..[ r.end, @uids.length ].min).each { |seq| result << [ seq, @uids[seq - 1] ] }
          end
        end
        result
      end

      # -- FETCH ---------------------------------------------------------------

      # Deep-frozen (not just the outer hash): shared read-only by every
      # connection thread.
      FETCH_MACROS = {
        "ALL" => %w[FLAGS INTERNALDATE RFC822.SIZE ENVELOPE].freeze,
        "FAST" => %w[FLAGS INTERNALDATE RFC822.SIZE].freeze,
        "FULL" => %w[FLAGS INTERNALDATE RFC822.SIZE ENVELOPE BODY].freeze
      }.freeze

      METADATA_ITEMS = %w[UID FLAGS INTERNALDATE RFC822.SIZE MODSEQ EMAILID THREADID SAVEDATE].freeze

      FETCH_ITEM_ATOMS = %w[UID FLAGS INTERNALDATE RFC822.SIZE ENVELOPE BODY
                            BODYSTRUCTURE RFC822 RFC822.HEADER RFC822.TEXT MODSEQ
                            EMAILID THREADID SAVEDATE PREVIEW].freeze

      # Validates a FETCH data item: a known atom, or BODY[.PEEK][section]
      # with an optional <origin.count> partial (count mandatory and
      # nonzero per the RFC 3501 grammar). Items can arrive as literals,
      # so the string may carry any byte - control bytes (CR/LF included)
      # are rejected outright, since the section is later echoed on the
      # untagged FETCH line and must not be able to forge extra lines.
      def valid_fetch_item?(item)
        return false if item.match?(/[\x00-\x1f\x7f]/)
        return true if FETCH_ITEM_ATOMS.include?(item.upcase)

        m = item.match(/\ABODY(?:\.PEEK)?\[(.*)\](<(\d+)(?:\.(\d+))?>)?\z/i) or return false
        return false if m[2] && (m[4].nil? || m[4].to_i.zero?)

        valid_fetch_section?(m[1])
      end

      # Section grammar: optional dotted part numbers, then nothing or
      # HEADER / TEXT / MIME (MIME only after a part number) /
      # HEADER.FIELDS[.NOT] with a non-empty header list (single SP
      # separators only - the label echo relies on this being canonical).
      def valid_fetch_section?(spec)
        numbers, rest = spec.match(/\A((?:\d+\.)*\d+)?\.?(.*)\z/).captures
        return true if rest.to_s.empty?

        case rest.upcase
        when "HEADER", "TEXT" then true
        when "MIME" then !numbers.nil?
        else rest.match?(/\AHEADER\.FIELDS(?:\.NOT)? \([^\s()][^()]*\)\z/i)
        end
      end

      # RFC 9051 (seq-number): a numeric message sequence number beyond
      # the number of messages in the mailbox gets a tagged BAD. Chunks
      # containing "*" clamp to the mailbox instead of failing.
      def bad_seq?(set, uid_mode)
        return false if uid_mode || set.to_s == "$"

        set.to_s.split(",").any? do |chunk|
          next false if chunk.include?("*")

          chunk.split(":", 2).any? { |n| n.to_i < 1 || n.to_i > @uids.length }
        end
      end

      def fetch(tag, args, uid_mode)
        set = args.shift
        return tagged(tag, "BAD FETCH expects a sequence set") unless set.is_a?(String)
        return tagged(tag, "BAD Message sequence number out of range") if bad_seq?(set, uid_mode)

        changedsince, vanished = extract_fetch_modifiers(args)
        if vanished && !(uid_mode && changedsince && @qresync)
          return tagged(tag, "BAD VANISHED requires UID FETCH with CHANGEDSINCE after ENABLE QRESYNC")
        end
        if (preview_error = collapse_preview_modifier(args))
          return tagged(tag, "BAD #{preview_error}")
        end

        # Macros are only valid as a single bare word, never inside a
        # parenthesized item list (RFC 3501 grammar).
        parenthesized = args.first == :lparen
        items = args.take_while { |a| a != :rparen }.reject { |a| a == :lparen }.map { |a| a.to_s }
        if !parenthesized && items.length == 1 && FETCH_MACROS.key?(items.first.upcase)
          items = FETCH_MACROS[items.first.upcase].dup
        end
        items << "UID" if uid_mode && items.none? { |i| i.casecmp?("UID") }
        return tagged(tag, "BAD FETCH expects data items") if items.empty?

        # Every item is evaluated for every message, so the list is what
        # multiplies a FETCH: the same item a hundred times over was a
        # hundred copies of each message in one response.
        items = items.uniq(&:upcase)
        return tagged(tag, "BAD Too many FETCH data items") if items.length > MAX_FETCH_ITEMS
        if (bad = items.find { |i| !valid_fetch_item?(i) })
          return tagged(tag, "BAD Unknown FETCH item #{echo_token(bad)}")
        end

        @condstore = true if changedsince || items.any? { |i| i.casecmp?("MODSEQ") }
        items << "MODSEQ" if @condstore && items.none? { |i| i.casecmp?("MODSEQ") }

        if vanished
          gone = vanished_ranges(@store.expunged_since(@selected[:mailbox_id], changedsince))
          gone = intersect_ranges(gone, parse_ranges(set, @uids.last || 0))
          untagged "VANISHED (EARLIER) #{ranges_to_set(gone)}" if gone.any?
        end

        wanted = resolve_set(set, uid_mode)
        wanted = wanted.select { |_seq, uid| (@modseqs[uid] || 1) > changedsince } if changedsince
        need_raw = items.any? { |i| !METADATA_ITEMS.include?(i.upcase) }
        each_fetched(wanted, need_raw) do |batch, messages|
          newly_seen = mark_fetched_seen(items, batch.filter_map { |_seq, uid| messages[uid] })
          batch.each do |seq, uid|
            msg = messages[uid] or next
            write_fetch_response(seq, msg, items, announce_seen: newly_seen.include?(uid))
          end
        end
        tagged tag, "OK FETCH completed"
      end

      # Pulls the RFC 7162 "(CHANGEDSINCE n [VANISHED])" modifier group
      # out of the argument list (it follows the item list); returns
      # [n, vanished?] or [nil, false]. A VANISHED without CHANGEDSINCE
      # still extracts (as [nil, true]) so fetch can reject it with BAD.
      def extract_fetch_modifiers(args)
        idx = args.index { |a| a.is_a?(String) && (a.casecmp?("CHANGEDSINCE") || a.casecmp?("VANISHED")) }
        return [ nil, false ] unless idx

        first = args[0..idx].rindex(:lparen) || idx
        last = args[(idx + 1)..].index(:rparen)
        last = last ? idx + 1 + last : idx + 1
        group = args.slice!(first..last)
        cs = group.index { |a| a.is_a?(String) && a.casecmp?("CHANGEDSINCE") }
        value = cs && group[cs + 1].is_a?(String) ? group[cs + 1].to_i : nil
        [ value, group.any? { |a| a.is_a?(String) && a.casecmp?("VANISHED") } ]
      end

      # Collapses "PREVIEW (LAZY)" to a plain PREVIEW item - LAZY only
      # permits skipping generation, and we always generate (RFC 8970).
      # Returns an error string for any other modifier.
      def collapse_preview_modifier(args)
        idx = args.index { |a| a.is_a?(String) && a.casecmp?("PREVIEW") }
        return nil unless idx && args[idx + 1] == :lparen

        mod = args[idx + 2]
        unless mod.is_a?(String) && mod.casecmp?("LAZY") && args[idx + 3] == :rparen
          return "Unknown PREVIEW modifier"
        end

        args.slice!((idx + 1)..(idx + 3))
        nil
      end

      def fetch_messages(uids, with_raw)
        return {} if uids.empty?

        result = @store.fetch(@selected[:mailbox_id], uids, with_raw)
        (result[:messages] || []).to_h { |m| [ m[:uid], m ] }
      end

      # Raised when a SEARCH/SORT/THREAD would parse more raw mail than
      # MAX_SEARCH_RAW_* allow; answered NO [LIMIT] (RFC 5530).
      class SearchLimitError < StandardError; end

      # Fetches +pairs+ ([seq, uid] in mailbox order) from the store in
      # bounded batches (see FETCH_META_BATCH / FETCH_RAW_BATCH*), yielding
      # each batch with its uid => message hash so the caller can answer as
      # it goes. Raw batches are sized from the metadata pass. A budget
      # ({ messages:, bytes: }, mutated) caps the raw work in total.
      def each_fetched(pairs, need_raw, budget: nil)
        pairs.each_slice(FETCH_META_BATCH) do |slice|
          messages = fetch_messages(slice.map(&:last), false)
          next yield(slice, messages) unless need_raw

          raw_batches(slice, messages, budget).each do |batch|
            yield batch, fetch_messages(batch.map(&:last), true)
          end
        end
      end

      def raw_batches(slice, messages, budget)
        batches = []
        bytes = 0
        slice.each do |seq, uid|
          size = messages[uid]&.dig(:size) or next

          if budget
            budget[:messages] -= 1
            budget[:bytes] -= size
            raise SearchLimitError, "Search too expensive, narrow the criteria" if budget[:messages].negative? || budget[:bytes].negative?
          end
          if batches.empty? || batches.last.length >= FETCH_RAW_BATCH || bytes + size > FETCH_RAW_BATCH_BYTES
            batches << []
            bytes = 0
          end
          batches.last << [ seq, uid ]
          bytes += size
        end
        batches
      end

      def search_raw_budget
        { messages: MAX_SEARCH_RAW_MESSAGES, bytes: MAX_SEARCH_RAW_BYTES }
      end

      # RFC 3501: RFC822, RFC822.TEXT and BODY[...] (without .PEEK)
      # implicitly set \Seen.
      def marks_seen?(items)
        items.any? do |item|
          item.casecmp?("RFC822") || item.casecmp?("RFC822.TEXT") ||
            item.match?(/\ABODY\[.*\](?:<\d+(?:\.\d+)?>)?\z/i)
        end
      end

      # Applies the implicit \Seen from non-PEEK body fetches in one batched
      # store_flags call (a client syncing N bodies would otherwise cost N
      # UPDATEs). Returns the uids whose flags changed.
      def mark_fetched_seen(items, msgs)
        return [] if @read_only || !marks_seen?(items)

        uids = msgs.filter_map { |m| m[:uid] unless (@flags[m[:uid]] || m[:flags]).include?("\\Seen") }
        return [] if uids.empty?

        result = @store.store_flags(@selected[:mailbox_id], uids, "+", [ "\\Seen" ])
        (result[:messages] || []).each do |uid, new_flags, modseq|
          @flags[uid] = new_flags
          @modseqs[uid] = modseq if modseq
        end
        uids
      end

      # Writes one message's FETCH response as it is built, instead of
      # assembling the whole line first: small items collect in a buffer,
      # a large literal goes to the socket on its own, so the response
      # for a message never holds more than one large item however many
      # BODY[...] sections were asked for.
      #
      # The transcript and trace get the response's shape only - item
      # names, flags, literal sizes. ENVELOPE, BODYSTRUCTURE, PREVIEW and
      # every literal are message content, which the stored transcript
      # promises not to hold.
      #
      # Each piece is appended as bytes: items come in different encodings
      # (a UTF-8 PREVIEW beside a binary body section), and joining those
      # as strings raises once both hold non-ASCII bytes.
      def write_fetch_response(seq, msg, items, announce_seen: false)
        wire = "* #{seq} FETCH (".b
        shape = +"* #{seq} FETCH ("
        first = true
        each_fetch_item(msg, items, announce_seen: announce_seen) do |text, literal, shown|
          separator = first ? "" : " "
          first = false
          wire << separator << text.b
          shape << separator << (shown || text) if shape.bytesize <= MAX_LOGGED_REPLY_BYTES
          next unless literal

          wire << "{#{literal.bytesize}}\r\n"
          shape << "{#{literal.bytesize}}<omitted>"
          if literal.bytesize >= FETCH_DIRECT_WRITE_BYTES
            @socket.write(wire)
            @socket.write(literal)
            wire = +"".b
          else
            wire << literal.b
          end
        end
        @socket.write(wire << ")\r\n")
        log_reply_shape(shape << ")")
      end

      # Yields each data item of one message's response as [text, literal,
      # shown]: the protocol text, the octets that follow it as a literal
      # (or nil), and what the log shows in place of the text (nil: the
      # text itself).
      #
      # An item that raises is answered with its empty form rather than
      # failing the command: by then part of the response is on the wire,
      # and one message whose bytes trip the MIME code must not make the
      # whole mailbox unreadable - a client re-fetches a failed range.
      def each_fetch_item(msg, items, announce_seen: false)
        parsed = nil
        parse = -> { parsed ||= Imap::Mime.parse(msg[:raw]) }
        flags = @flags[msg[:uid]] || msg[:flags]
        failed = false

        items.each do |item|
          piece = begin
            fetch_item(item, msg, flags, parse)
          rescue StandardError, SystemStackError => e
            unless failed
              @store.log(:error, "IMAP FETCH item #{echo_token(item)} failed for uid #{msg[:uid]}: " \
                                 "#{e.class}: #{e.message} #{e.backtrace&.first}")
            end
            failed = true
            empty_fetch_item(item)
          end
          yield piece if piece
        end

        # Notify the client of the implicit \Seen unless FLAGS was already
        # in the response.
        yield [ "FLAGS (#{flags.join(" ")})" ] if announce_seen && items.none? { |i| i.casecmp?("FLAGS") }
      end

      def fetch_item(item, msg, flags, parse)
        case item.upcase
        when "UID"           then [ "UID #{msg[:uid]}" ]
        when "MODSEQ"        then [ "MODSEQ (#{@modseqs[msg[:uid]] || msg[:modseq] || 1})" ]
        when "FLAGS"         then [ "FLAGS (#{flags.join(" ")})" ]
        when "INTERNALDATE"  then [ %(INTERNALDATE "#{internal_date(msg)}") ]
        when "RFC822.SIZE"   then [ "RFC822.SIZE #{msg[:size]}" ]
        when "ENVELOPE"      then [ "ENVELOPE #{Imap::Mime.envelope(parse.call)}", nil, "ENVELOPE <omitted>" ]
        when "BODY"          then [ "BODY #{Imap::Mime.bodystructure(parse.call)}", nil, "BODY <omitted>" ]
        when "BODYSTRUCTURE"
          [ "BODYSTRUCTURE #{Imap::Mime.bodystructure(parse.call, extended: true)}", nil, "BODYSTRUCTURE <omitted>" ]
        when "EMAILID"       then [ "EMAILID (#{msg[:email_id]})" ] if msg[:email_id]
        when "THREADID"      then [ msg[:thread_id] ? "THREADID (#{msg[:thread_id]})" : "THREADID NIL" ]
        when "SAVEDATE"
          [ msg[:saved_date] ? %(SAVEDATE "#{Time.at(msg[:saved_date]).strftime("%d-%b-%Y %H:%M:%S %z")}") : "SAVEDATE NIL" ]
        when "PREVIEW"
          [ "PREVIEW #{Imap::Mime.quote(Imap::Mime.preview(parse.call))}", nil, "PREVIEW <omitted>" ]
        when "RFC822"        then [ "RFC822 ", msg[:raw].to_s ]
        when "RFC822.HEADER" then [ "RFC822.HEADER ", parse.call.header_block ]
        when "RFC822.TEXT"   then [ "RFC822.TEXT ", parse.call.body ]
        else
          m = item.match(/\ABODY(\.PEEK)?\[(.*)\](?:<(\d+)(?:\.(\d+))?>)?\z/i) or return nil
          section, start, count = m[2], m[3], m[4]
          data = Imap::Mime.section(parse.call, section)
          label = +"BODY[#{section.upcase}]"
          if data && start
            # Clamped to the data before slicing: an origin or count past
            # a machine word ("<99999999999999999999.5>") is otherwise a
            # RangeError, and it selects nothing either way.
            origin = [ start.to_i, data.bytesize ].min
            data = data.byteslice(origin, count ? [ count.to_i, data.bytesize ].min : data.bytesize).to_s
            label << "<#{start}>"
          end
          data ? [ "#{label} ", data ] : [ "#{label} NIL" ]
        end
      end

      # The grammar's empty value for an item that could not be produced:
      # NIL for the nstring items, an all-NIL envelope, a bare text/plain
      # structure. Metadata items never get here.
      def empty_fetch_item(item)
        case item.upcase
        when "ENVELOPE" then [ "ENVELOPE (NIL NIL NIL NIL NIL NIL NIL NIL NIL NIL)" ]
        when "BODY", "BODYSTRUCTURE" then [ %(#{item.upcase} ("TEXT" "PLAIN" NIL NIL NIL "7BIT" 0 0)) ]
        when "PREVIEW", "RFC822", "RFC822.HEADER", "RFC822.TEXT" then [ "#{item.upcase} NIL" ]
        else
          m = item.match(/\ABODY(?:\.PEEK)?\[(.*)\]/i)
          [ "BODY[#{m[1].upcase}] NIL" ] if m
        end
      end

      def internal_date(msg)
        Time.at(msg[:internal_date]).strftime("%d-%b-%Y %H:%M:%S %z")
      end

      # -- STORE / COPY --------------------------------------------------------

      CANONICAL_FLAGS = {
        "\\seen" => "\\Seen", "\\answered" => "\\Answered", "\\flagged" => "\\Flagged",
        "\\deleted" => "\\Deleted", "\\draft" => "\\Draft"
      }.freeze

      # Canonicalizes system-flag spellings and dedupes case-insensitively
      # (flags are atoms). Returns nil if the list names a "\" flag the
      # server doesn't define - clients cannot invent system flags - or a
      # keyword that isn't an atom: flags may arrive as literals, so any
      # byte can show up here, and they are echoed in FETCH responses.
      def parse_flag_list(raw)
        flags = raw.map { |f| CANONICAL_FLAGS.fetch(f.downcase, f) }
        return nil unless flags.all? { |f| CANONICAL_FLAGS.value?(f) || valid_keyword?(f) }

        flags.uniq(&:downcase)
      end

      # RFC 3501 atom minus the flag-extension backslash: 7-bit printable,
      # none of ( ) { % * " \ ] or control bytes, non-empty and short.
      def valid_keyword?(flag)
        flag.bytesize.between?(1, MAX_KEYWORD_BYTES) && flag.ascii_only? &&
          flag.match?(/\A[\x21-\x7e]+\z/) && !flag.match?(/[(){%*"\\\]]/)
      end

      # [number of keywords, their bytes together] in a flag list; system
      # flags are not keywords.
      def keyword_load(flags)
        keywords = flags.reject { |f| f.start_with?("\\") }
        [ keywords.length, keywords.sum(&:bytesize) ]
      end

      # True when the list holds more keywords than one message may carry.
      def keywords_over_limit?(flags)
        count, bytes = keyword_load(flags)
        count > MAX_KEYWORDS || bytes > MAX_MESSAGE_KEYWORD_BYTES
      end

      def store(tag, args, uid_mode)
        set = args.shift
        unchangedsince = nil
        # RFC 7162: store-modifier group precedes the item, e.g.
        # STORE 1:* (UNCHANGEDSINCE 620162338) +FLAGS.SILENT (\Deleted)
        if args.first == :lparen && args[1].is_a?(String) && args[1].casecmp?("UNCHANGEDSINCE")
          unless args[2].is_a?(String) && args[2].match?(/\A\d+\z/) && args[3] == :rparen
            return tagged(tag, "BAD UNCHANGEDSINCE expects a mod-sequence")
          end

          unchangedsince = args[2].to_i
          args.shift(4)
          @condstore = true
        end
        item = args.shift
        return tagged(tag, "BAD STORE expects a sequence set and item") unless set.is_a?(String) && item.is_a?(String)
        return tagged(tag, "BAD Message sequence number out of range") if bad_seq?(set, uid_mode)
        return tagged(tag, "NO Mailbox is read-only") if @read_only

        m = item.match(/\A([+-]?)FLAGS(\.SILENT)?\z/i)
        return tagged(tag, "BAD Unknown STORE item #{echo_token(item)}") unless m

        mode = m[1].empty? ? "=" : m[1]
        silent = !m[2].nil?
        # Grammar: a flag list "()" (possibly empty) or one-or-more bare
        # flag atoms - no flag argument at all is BAD.
        return tagged(tag, "BAD STORE expects a flag list") if args.none? { |a| a == :lparen || a.is_a?(String) }

        flags = parse_flag_list(args.select { |a| a.is_a?(String) })
        return tagged(tag, "BAD Invalid flag list") if flags.nil?

        flags = flags.reject { |f| f == "\\Recent" }
        # Removing names any number of keywords; setting or adding may
        # not name more than a message can hold.
        if mode != "-" && keywords_over_limit?(flags)
          return tagged(tag, "NO [LIMIT] STORE failed: too many keywords on a message")
        end

        wanted = resolve_set(set, uid_mode)
        failed = []
        if unchangedsince
          # Against the store's mod-sequences, not only this session's
          # snapshot: a change another session made since the last
          # resync is exactly what UNCHANGEDSINCE exists to catch.
          current = current_modseqs(wanted.map(&:last))
          wanted, failed = wanted.partition { |_seq, uid| (current[uid] || @modseqs[uid] || 1) <= unchangedsince }
        end
        return tagged(tag, store_completion(failed, uid_mode)) if wanted.empty?
        if mode == "+" && wanted.any? { |_seq, uid| keyword_overflow?(@flags[uid] || [], flags) }
          return tagged(tag, "NO [LIMIT] STORE failed: too many keywords on a message")
        end

        result = @store.store_flags(@selected[:mailbox_id], wanted.map(&:last), mode, flags)
        # The store's own check: the snapshot this session judged by was
        # stale (another session added keywords in between).
        return tagged(tag, "NO [LIMIT] STORE failed: too many keywords on a message") if result[:code] == :limit

        updated = {}
        (result[:messages] || []).each do |uid, new_flags, modseq|
          updated[uid] = new_flags
          @flags[uid] = new_flags
          @modseqs[uid] = modseq if modseq
        end

        unless silent
          wanted.each do |seq, uid|
            next unless updated.key?(uid)

            parts = [ "FLAGS (#{updated[uid].join(" ")})" ]
            parts << "MODSEQ (#{@modseqs[uid] || 1})" if @condstore
            parts << "UID #{uid}" if uid_mode
            untagged "#{seq} FETCH (#{parts.join(" ")})"
          end
        end
        tagged tag, store_completion(failed, uid_mode)
      end

      # uid => mod-sequence as the store has it now, read in metadata
      # batches (no message bytes).
      def current_modseqs(uids)
        uids.each_slice(FETCH_META_BATCH).each_with_object({}) do |slice, found|
          fetch_messages(slice, false).each { |uid, msg| found[uid] = msg[:modseq] if msg[:modseq] }
        end
      end

      # True when adding +flags+ to a message carrying +current+ would
      # leave it with more keywords than a message may hold (MAX_KEYWORDS,
      # MAX_MESSAGE_KEYWORD_BYTES). One command's list is capped in store,
      # but +FLAGS accumulates: forty commands used to hang five thousand
      # keywords on one message, all of them re-sent in every FETCH FLAGS
      # and every snapshot. System flags don't count, so a message at the
      # cap - or one that was over it before the cap existed - can still
      # be marked seen or deleted; only growing its keywords is refused.
      def keyword_overflow?(current, flags)
        added = flags.reject { |f| f.start_with?("\\") || current.any? { |c| c.casecmp?(f) } }
        return false if added.empty?

        keywords_over_limit?(current + added)
      end

      # RFC 7162: messages skipped by UNCHANGEDSINCE are reported in a
      # MODIFIED response code on the (still OK) tagged completion.
      def store_completion(failed, uid_mode)
        return "OK STORE completed" if failed.empty?

        ids = failed.map { |seq, uid| uid_mode ? uid : seq }
        "OK [MODIFIED #{compress_set(ids)}] Conditional STORE completed"
      end

      def copy(tag, args, uid_mode)
        set, dest = args
        return tagged(tag, "BAD COPY expects a sequence set and mailbox") unless set.is_a?(String) && dest.is_a?(String)
        return tagged(tag, "BAD Message sequence number out of range") if bad_seq?(set, uid_mode)

        dest_name = mailbox_name_arg(tag, dest, "COPY") or return
        wanted = resolve_set(set, uid_mode)
        return tagged(tag, "OK COPY completed (nothing to copy)") if wanted.empty?

        result = @store.copy(@selected[:mailbox_id], wanted.map(&:last), dest_name)
        if result[:error]
          store_failure(tag, "COPY", result)
        else
          copyuid = "#{result[:uid_validity]} #{result[:src_uids].join(",")} #{result[:dest_uids].join(",")}"
          tagged tag, "OK [COPYUID #{copyuid}] COPY completed"
        end
      end

      # RFC 6851 MOVE: a single atomic store operation, so the message can
      # never exist in both mailboxes (or neither) on a failure.
      def move(tag, args, uid_mode)
        set, dest = args
        return tagged(tag, "BAD MOVE expects a sequence set and mailbox") unless set.is_a?(String) && dest.is_a?(String)
        return tagged(tag, "BAD Message sequence number out of range") if bad_seq?(set, uid_mode)
        return tagged(tag, "NO Mailbox is read-only") if @read_only

        dest_name = mailbox_name_arg(tag, dest, "MOVE") or return
        wanted = resolve_set(set, uid_mode)
        return tagged(tag, "OK MOVE completed (nothing to move)") if wanted.empty?

        result = @store.move(@selected[:mailbox_id], wanted.map(&:last), dest_name)
        return store_failure(tag, "MOVE", result) if result[:error]

        # RFC 6851: COPYUID rides an untagged OK and precedes the EXPUNGEs.
        untagged "OK [COPYUID #{result[:uid_validity]} #{result[:src_uids].join(",")} #{result[:dest_uids].join(",")}]"
        report_removed(result[:src_uids])
        tagged tag, "OK MOVE completed"
      end

      # -- SEARCH ----------------------------------------------------------------

      # Matching is byte-oriented, so only ASCII-clean charsets are honest
      # to accept (RFC 3501 requires US-ASCII and UTF-8 support).
      SEARCH_CHARSETS = %w[US-ASCII UTF-8].freeze

      # Raised for malformed search criteria; the message becomes the BAD text.
      class SearchSyntaxError < StandardError; end

      # A compiled search key with the cheapest data it can be answered
      # from: the session snapshot alone (uid, seq, flags, modseq, and
      # store-pushed-down content), store metadata (size, dates, ids), or
      # the raw message bytes. search_hits filters level by level so a
      # narrow key never makes the store ship the whole mailbox.
      LEVEL_SNAPSHOT = 0
      LEVEL_META = 1
      LEVEL_RAW = 2

      SearchKey = Struct.new(:level, :fn) do
        def call(seq, msg) = fn.call(seq, msg)
      end

      ESEARCH_OPTIONS = %w[MIN MAX COUNT ALL SAVE].freeze

      def search(tag, args, uid_mode)
        criteria = args.dup
        @search_modseq = false
        return_opts = parse_search_return(criteria)
        if criteria.first.is_a?(String) && criteria.first.casecmp?("CHARSET")
          charset = criteria.shift(2)[1].to_s
          unless SEARCH_CHARSETS.any? { |c| charset.casecmp?(c) }
            return tagged(tag, "NO [BADCHARSET (#{SEARCH_CHARSETS.join(" ")})] Charset not supported")
          end
        end

        hits = search_hits(criteria, uid_mode)
        save_search_result(hits, return_opts) if return_opts&.include?("SAVE")

        ids = hits.map { |seq, uid| uid_mode ? uid : seq }
        # RFC 7162: a MODSEQ search key adds "(MODSEQ n)" / "MODSEQ n"
        # (highest modseq among the matches) to the response.
        modseq_max = @search_modseq && hits.any? ? hits.map { |_seq, uid| @modseqs[uid] || 1 }.max : nil
        if return_opts
          display_opts = return_opts - [ "SAVE" ]
          return tagged(tag, "OK SEARCH completed") if display_opts.empty?

          response = esearch_response(tag, ids, display_opts, uid_mode)
          response << " MODSEQ #{modseq_max}" if modseq_max
          untagged response
        else
          response = +"SEARCH #{ids.join(" ")}".rstrip
          response << " (MODSEQ #{modseq_max})" if modseq_max
          untagged response
        end
        tagged tag, "OK SEARCH completed"
      rescue SearchSyntaxError => e
        tagged tag, "BAD #{e.message}"
      rescue SearchLimitError => e
        tagged tag, "NO [LIMIT] #{e.message}"
      end

      SORT_KEYS = %w[ARRIVAL CC DATE FROM SIZE SUBJECT TO].freeze
      RAW_SORT_KEYS = %w[CC DATE FROM SUBJECT TO].freeze

      # RFC 5256 SORT: "(criteria) charset search-keys". Matches like
      # SEARCH, then orders by the criteria in turn (REVERSE flips the
      # single following criterion), final tiebreak ascending sequence.
      def sort(tag, args, uid_mode)
        criteria = parse_sort_criteria(args)
        return tagged(tag, "BAD #{criteria}") if criteria.is_a?(String)

        charset = args.shift
        unless charset.is_a?(String) && SEARCH_CHARSETS.any? { |c| charset.casecmp?(c) }
          return tagged(tag, "NO [BADCHARSET (#{SEARCH_CHARSETS.join(" ")})] Charset not supported")
        end
        return tagged(tag, "BAD SORT expects search criteria") if args.empty?

        @search_modseq = false
        hits = search_hits(args, uid_mode)
        need_raw = criteria.any? { |key, _rev| RAW_SORT_KEYS.include?(key) }
        # Sort values are extracted per batch; raw bytes never accumulate.
        keyed = []
        each_fetched(hits, need_raw, budget: need_raw ? search_raw_budget : nil) do |batch, messages|
          batch.each do |seq, uid|
            check_search_deadline
            (msg = messages[uid]) && keyed << [ seq, uid, sort_values(msg, criteria) ]
          end
        end
        sorted = keyed.sort do |a, b|
          order = 0
          criteria.each_with_index do |(_key, reverse), i|
            order = a[2][i] <=> b[2][i]
            order = -order if reverse
            break unless order.zero?
          end
          order.zero? ? a[0] <=> b[0] : order
        end

        ids = sorted.map { |seq, uid, _values| uid_mode ? uid : seq }
        untagged +"SORT #{ids.join(" ")}".rstrip
        tagged tag, "OK SORT completed"
      rescue SearchSyntaxError => e
        tagged tag, "BAD #{e.message}"
      rescue SearchLimitError => e
        tagged tag, "NO [LIMIT] #{e.message}"
      end

      # Returns [[KEY, reverse?], ...] or an error String.
      def parse_sort_criteria(args)
        return "SORT expects a criteria list" unless args.shift == :lparen

        criteria = []
        reverse = false
        loop do
          token = args.shift
          return "SORT expects a criteria list" if token.nil?
          break if token == :rparen

          name = token.to_s.upcase
          if name == "REVERSE"
            reverse = true
          elsif SORT_KEYS.include?(name)
            criteria << [ name, reverse ]
            reverse = false
          else
            return "Unknown SORT criterion #{echo_token(name)}"
          end
        end
        return "SORT expects at least one criterion" if criteria.empty?
        return "REVERSE expects a following criterion" if reverse

        criteria
      end

      # One comparable value per criterion. Address criteria use the
      # addr-mailbox (localpart) of the first address; DATE falls back to
      # INTERNALDATE when the Date header is missing or unparseable.
      def sort_values(msg, criteria)
        headers = nil
        read_header = lambda do |name|
          headers ||= Imap::Mime.parse_headers(Imap::Mime.split_header(msg[:raw].to_s)[0])
          headers[name]&.first.to_s
        end

        criteria.map do |key, _reverse|
          case key
          when "ARRIVAL" then msg[:internal_date]
          when "SIZE"    then msg[:size]
          when "DATE" then sent_time(read_header.call("date"), msg)
          when "FROM" then first_addr_mailbox(read_header.call("from"))
          when "TO"   then first_addr_mailbox(read_header.call("to"))
          when "CC"   then first_addr_mailbox(read_header.call("cc"))
          when "SUBJECT" then base_subject(read_header.call("subject"))
          end
        end
      end

      # The Date header as epoch seconds, INTERNALDATE when it is missing
      # or unparseable. The header is the sender's to write, and
      # Time.parse raises more than ArgumentError on what it can be made
      # to hold (RangeError for an out-of-range field): any failure to
      # read one message's date is that message's fallback, never the
      # mailbox's failed SORT or THREAD.
      def sent_time(value, msg)
        Time.parse(value.to_s).to_i
      rescue StandardError
        msg[:internal_date]
      end

      def first_addr_mailbox(value)
        Imap::Mime.parse_addresses(value).first&.at(1).to_s.downcase
      end

      # RFC 5256 §2.1 base subject, simplified: strip trailing "(fwd)"
      # and leading re:/fw:/fwd: markers (with optional [blah]).
      # Case-insensitive by downcasing.
      def base_subject(subject)
        strip_subject_markers(normalize_subject(subject))
      end

      # Whitespace-collapsed, downcased, and cut to MAX_BASE_SUBJECT_BYTES
      # first (scrubbed, in case the cut split a multibyte character).
      def normalize_subject(subject)
        subject.to_s.byteslice(0, MAX_BASE_SUBJECT_BYTES).to_s.scrub.gsub(/\s+/, " ").strip.downcase
      end

      # Each marker run comes off in one anchored match, so the strip is
      # linear in the subject however long the re: re: re: chain; a second
      # pass catches a run the other end exposed ("re: x (fwd)" needs one
      # of each), and a third can only be a no-op.
      def strip_subject_markers(s)
        2.times do
          before = s
          s = s.sub(/\A(?:(?:re|fwd?) ?(?:\[[^\]]*\])? ?: ?)+/, "")
          s = s.sub(/(?: ?\(fwd\))+ ?\z/, "")
          break if s == before
        end
        s
      end

      # -- THREAD (RFC 5256) -------------------------------------------------------

      THREAD_ALGORITHMS = %w[ORDEREDSUBJECT REFERENCES].freeze

      # RFC 5256 THREAD: "<algorithm> <charset> <search keys>". Matches
      # like SEARCH, then arranges the matches into conversation trees.
      def thread(tag, args, uid_mode)
        algorithm = args.shift.to_s.upcase
        return tagged(tag, "BAD Unknown THREAD algorithm #{echo_token(algorithm)}") unless THREAD_ALGORITHMS.include?(algorithm)

        charset = args.shift
        unless charset.is_a?(String) && SEARCH_CHARSETS.any? { |c| charset.casecmp?(c) }
          return tagged(tag, "NO [BADCHARSET (#{SEARCH_CHARSETS.join(" ")})] Charset not supported")
        end
        return tagged(tag, "BAD THREAD expects search criteria") if args.empty?

        @search_modseq = false
        hits = search_hits(args, uid_mode)
        # Threading facts are read off each batch's headers; raw bytes
        # never accumulate.
        entries = []
        each_fetched(hits, true, budget: search_raw_budget) do |batch, messages|
          batch.each do |seq, uid|
            check_search_deadline
            (msg = messages[uid]) && entries << thread_entry(seq, uid, msg, uid_mode)
          end
        end

        threads = algorithm == "REFERENCES" ? references_threads(entries) : ordered_subject_threads(entries)
        untagged "THREAD #{threads.join}".rstrip
        tagged tag, "OK THREAD completed"
      rescue SearchSyntaxError => e
        tagged tag, "BAD #{e.message}"
      rescue SearchLimitError => e
        tagged tag, "NO [LIMIT] #{e.message}"
      end

      # The facts threading needs about one matched message, read off its
      # headers: ancestry (References, falling back to In-Reply-To), base
      # subject, and the sent date (INTERNALDATE when unparseable, as in
      # SORT).
      def thread_entry(seq, uid, msg, uid_mode)
        headers = Imap::Mime.parse_headers(Imap::Mime.split_header(msg[:raw].to_s)[0])
        subject = normalize_subject(headers["subject"]&.first)
        base = strip_subject_markers(subject)
        references = trim_references(header_msg_ids(headers, "references"))
        references = header_msg_ids(headers, "in-reply-to").first(1) if references.empty?
        { num: uid_mode ? uid : seq, uid: uid, date: sent_time(headers["date"]&.first, msg),
          message_id: header_msg_ids(headers, "message-id").first,
          references: references,
          subject: base,
          # A re:/fwd: prefix marks a reply for the subject-merge step
          # (the non-reply wins a merged thread's root).
          reply: base != subject }
      end

      def header_msg_ids(headers, name)
        headers[name].to_a.flat_map { |v| v.scan(/<([^>]+)>/) }.flatten
      end

      # Keeps the oldest 8 and the newest ids of an over-long References
      # chain (MAX_THREAD_REFERENCES in total): the root anchors the thread,
      # the tail names the parent, the middle is what a hostile header pads.
      def trim_references(ids)
        return ids if ids.length <= MAX_THREAD_REFERENCES

        ids.first(8) + ids.last(MAX_THREAD_REFERENCES - 8)
      end

      # ORDEREDSUBJECT ("poor man's threading"): one linear thread per
      # base subject, messages ordered by sent date, threads by their
      # first message's date.
      def ordered_subject_threads(entries)
        groups = entries.group_by { |e| e[:subject] }.values
        groups.each { |group| group.sort_by! { |e| [ e[:date], e[:uid] ] } }
        groups.sort_by { |group| [ group.first[:date], group.first[:uid] ] }
              .map { |group| "(#{group.map { |e| e[:num] }.join(" ")})" }
      end

      # REFERENCES (the JWZ algorithm as RFC 5256 specifies it): build the
      # ancestry forest from References chains - creating placeholder
      # containers for referenced messages outside the result set - then
      # prune the placeholders, merge root threads sharing a base subject,
      # sort siblings by date, and render.
      #
      # Each link is first checked for a loop. Linking something that has
      # no children yet cannot make one; anything else means walking the
      # would-be parent's ancestors, which costs the depth of the tree -
      # chains written to grow one tree thousands deep made a thousand
      # small messages half a minute of CPU. The walks draw on a
      # per-command budget (MAX_THREAD_LINK_STEPS); once it is spent the
      # remaining links are not made and those messages thread where they
      # already stand.
      def references_threads(entries)
        @thread_link_steps = MAX_THREAD_LINK_STEPS
        containers = Hash.new { |h, k| h[k] = { entry: nil, children: [], parent: nil } }
        entries.each do |entry|
          id = entry[:message_id] || "no-id-#{entry[:uid]}"
          id = "#{id}-dup-#{entry[:uid]}" if containers[id][:entry]
          container = containers[id]
          container[:entry] = entry

          # Link each adjacent pair of the References chain, never
          # re-parenting an already-linked container and never
          # introducing a loop.
          previous = nil
          entry[:references].each do |ref|
            node = containers[ref]
            if previous && !node.equal?(previous) && node[:parent].nil? && !thread_ancestor?(node, previous)
              adopt(previous, node)
            end
            previous = node
          end
          # The message's own parent is its last reference, overriding
          # any speculative link an earlier chain made (unless that
          # would loop).
          if previous && !previous.equal?(container) && !thread_ancestor?(container, previous)
            disown(container)
            adopt(previous, container)
          end
        end

        roots = prune_placeholders(containers.values.select { |c| c[:parent].nil? })
        roots = merge_threads_by_subject(roots)
        sort_threads(roots)
        roots.map { |root| render_thread(root) }
      end

      def adopt(parent, child)
        child[:parent] = parent
        parent[:children] << child
      end

      # Unlinks +child+ from its parent (by identity: two empty
      # placeholders are == to each other).
      def disown(child)
        parent = child[:parent] or return

        @thread_link_steps -= parent[:children].length
        parent[:children].delete_if { |c| c.equal?(child) }
        child[:parent] = nil
      end

      # True when +node+ is +other+ or one of its ancestors - and when the
      # command's walk budget is spent, since a link that can't be proven
      # loop-free is not made.
      def thread_ancestor?(node, other)
        # A node without children is nobody's ancestor but its own: the
        # usual case (a message, or a reference, seen for the first time)
        # needs no walk at all.
        return node.equal?(other) if node[:children].empty?

        while other
          return true if other.equal?(node)
          return true if (@thread_link_steps -= 1).negative?

          other = other[:parent]
        end
        false
      end

      # JWZ step 2: drop placeholders for messages outside the result
      # set, promoting their children - except that a placeholder at the
      # root keeps a multi-child sibling group together (it renders as
      # "((a)(b))"). Top down over an explicit stack rather than
      # recursion: a References chain is as deep as the client makes it,
      # and the Ruby stack is not the place to find out how deep. Each
      # node is looked at once - promoting level by level instead copies
      # a growing child list at every placeholder of a long chain.
      def prune_placeholders(roots)
        kept = roots.flat_map do |root|
          next [ root ] if root[:entry]

          children = surviving_children(root)
          if children.size > 1
            root[:children] = children
            [ root ]
          else
            children.each { |child| child[:parent] = nil }
          end
        end

        stack = kept.dup
        until stack.empty?
          node = stack.pop
          node[:children] = surviving_children(node) if node[:entry]
          node[:children].each { |child| child[:parent] = node }
          stack.concat(node[:children])
        end
        kept
      end

      # The messages directly under +node+ once the placeholders between
      # are dissolved, in order.
      def surviving_children(node)
        found = []
        stack = node[:children].reverse
        until stack.empty?
          child = stack.pop
          if child[:entry]
            found << child
          else
            stack.concat(child[:children].reverse)
          end
        end
        found
      end

      # RFC 5256 step 4: root threads sharing a base subject merge into
      # one - under the placeholder if either is one, under the
      # non-reply if exactly one message lacks a re:/fwd: prefix, and
      # under a fresh placeholder when neither is clearly the parent.
      def merge_threads_by_subject(roots)
        table = {}
        slots = {} # subject => its thread's index in merged
        merged = []
        replace = lambda do |_old, new, subject|
          merged[slots[subject]] = new
          table[subject] = new
        end

        roots.each do |root|
          subject = thread_subject(root)
          other = table[subject] unless subject.empty?
          if other.nil?
            unless subject.empty?
              table[subject] = root
              slots[subject] = merged.length
            end
            merged << root
          elsif other[:entry].nil? && root[:entry].nil?
            root[:children].each { |c| adopt(other, c) }
          elsif other[:entry].nil?
            adopt(other, root)
          elsif root[:entry].nil?
            replace.call(other, root, subject)
            adopt(root, other)
          elsif other[:entry][:reply] && !root[:entry][:reply]
            replace.call(other, root, subject)
            adopt(root, other)
          elsif root[:entry][:reply] && !other[:entry][:reply]
            adopt(other, root)
          else
            placeholder = { entry: nil, children: [], parent: nil }
            replace.call(other, placeholder, subject)
            adopt(placeholder, other)
            adopt(placeholder, root)
          end
        end
        merged
      end

      # The base subject a thread is known by: its message's, or the
      # first descendant's for a placeholder.
      def thread_subject(node)
        node = node[:children].first until node.nil? || node[:entry]
        node ? node[:entry][:subject] : ""
      end

      # RFC 5256 steps 5-6: siblings sort by sent date (mailbox order as
      # the tiebreak), deepest lists first so that a placeholder's first
      # child is already its earliest; the root set sorts the same way.
      # Iterative, like prune_placeholders.
      def sort_threads(nodes)
        lists = [ nodes ]
        i = 0
        while i < lists.length
          lists[i].each { |node| lists << node[:children] unless node[:children].empty? }
          i += 1
        end
        lists.reverse_each { |list| list.sort_by! { |node| thread_sort_key(node) } }
      end

      def thread_sort_key(node)
        node = node[:children].first while node[:entry].nil?
        [ node[:entry][:date], node[:entry][:uid] ]
      end

      # RFC 5256 rendering: a linear descent stays in one list
      # ("(2 3 4)"); a fork nests each branch ("(2 (3)(4))"); a
      # parentless sibling group opens with a nested thread ("((3)(4))").
      # Forks are rendered from a work stack (a pending ")" closes the
      # enclosing list once its branches are out), not by recursion.
      def render_thread(root)
        out = +""
        work = [ root ]
        until work.empty?
          item = work.pop
          next out << item if item.is_a?(String)

          out << "("
          node = item
          parts = []
          while node
            parts << node[:entry][:num].to_s if node[:entry]
            case node[:children].size
            when 0 then node = nil
            when 1 then node = node[:children].first
            else
              out << parts.join(" ") << (parts.empty? ? "" : " ")
              parts = nil
              work << ")"
              node[:children].reverse_each { |child| work << child }
              node = nil
            end
          end
          out << parts.join(" ") << ")" if parts
        end
        out
      end

      # Evaluates search-key tokens against the current snapshot and
      # returns matching [seq, uid] pairs in mailbox order. Three phases,
      # each over the previous one's survivors: snapshot-level keys need
      # no store call at all (UID SEARCH UID 1 on a million messages
      # touches none of them); metadata keys fetch in batches without raw
      # bytes; content keys the store can't answer pull raw bytes in
      # batches, under the MAX_SEARCH_RAW_* budget. Raises
      # SearchSyntaxError on bad keys, SearchLimitError past the budget.
      def search_hits(criteria, uid_mode)
        @search_key_count = 0
        @search_store_keys = 0
        @search_raw_keys = 0
        @search_deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + MAX_SEARCH_SECONDS
        @search_memo = {}
        matchers = []
        matchers << parse_search_key(criteria, uid_mode) until criteria.empty?
        matchers.compact!
        by_level = matchers.group_by(&:level)
        snapshot_keys = by_level.fetch(LEVEL_SNAPSHOT, [])

        # One reusable stub: snapshot keys read uid from it and flags /
        # modseq from the session tables, never from a fetched row.
        stub = {}
        hits = []
        @uids.each_with_index do |uid, idx|
          stub[:uid] = uid
          hits << [ idx + 1, uid ] if snapshot_keys.all? { |k| k.call(idx + 1, stub) }
        end
        hits = filter_fetched(hits, by_level[LEVEL_META], false) if by_level[LEVEL_META] && hits.any?
        hits = filter_fetched(hits, by_level[LEVEL_RAW], true) if by_level[LEVEL_RAW] && hits.any?
        hits
      ensure
        @search_memo = nil
      end

      # What a search key resolves to is computed once per command, however
      # often the command repeats it: the same sequence set or the same
      # store-answered key a thousand times over is one set of ranges, one
      # store query, one result set. (Each used to build its own.)
      def search_memo(*key)
        @search_memo.fetch(key) { @search_memo[key] = yield }
      end

      # The uids a store-answered key matches, fetched when the first
      # message is tested against it and shared by every repeat of the key.
      # A command may hold MAX_SEARCH_STORE_KEYS different ones.
      def pushdown_uids(*key, &query)
        search_memo(:pushdown, *key) do
          @search_store_keys += 1
          raise SearchLimitError, "Too many search keys" if @search_store_keys > MAX_SEARCH_STORE_KEYS

          loaded = nil
          -> { loaded ||= pushdown_result(query.call) }
        end
      end

      # A store search that fails matches nothing, same as a failed fetch
      # in search_hits - except the one the store gave up on for taking
      # too long (code :limit), which fails the command: "no messages" is
      # not what the search found.
      def pushdown_result(result)
        raise SearchLimitError, "Search took too long, narrow the criteria" if result[:code] == :limit

        (result[:uids] || []).to_set
      end

      # A sequence-set search key as merged ranges (see parse_ranges) - a
      # few ranges to binary-search per message, not a Set of every
      # message the set covers, per key. nil for a mailbox with nothing
      # in it (resolve_set's answer too: no set is parsed against it).
      def search_ranges(set, uid_mode)
        return nil if @uids.empty?

        search_memo(:ranges, set, uid_mode) { parse_ranges(set, uid_mode ? @uids.last : @uids.length) }
      end

      def filter_fetched(pairs, keys, need_raw)
        survivors = []
        each_fetched(pairs, need_raw, budget: need_raw ? search_raw_budget : nil) do |batch, messages|
          batch.each do |seq, uid|
            check_search_deadline
            msg = messages[uid] or next
            survivors << [ seq, uid ] if keys.all? { |k| k.call(seq, msg) }
            # What the keys read off this message (see parsed_for_search)
            # is theirs to share and nobody's to keep.
            msg.delete(:search)
          end
        end
        survivors
      end

      # See MAX_SEARCH_SECONDS. SORT and THREAD call it for their own
      # pass over the matches too.
      def check_search_deadline
        return unless @search_deadline && Process.clock_gettime(Process::CLOCK_MONOTONIC) > @search_deadline

        raise SearchLimitError, "Search took too long, narrow the criteria"
      end

      # One message's parse, shared by every raw-level key of the
      # command: each key used to split and parse the header (or
      # downcase the whole message) again for itself, so the work was
      # keys times bytes - 64 HEADER keys over 8 MiB of headers took 25 s
      # (audit 2026-12-22 L30). Kept on the fetched message for as long
      # as the keys are looking at it (filter_fetched drops it).
      def parsed_for_search(msg)
        msg[:search] ||= {}
      end

      def search_split(msg)
        parsed_for_search(msg)[:split] ||= Imap::Mime.split_header(msg[:raw].to_s)
      end

      def search_headers(msg)
        parsed_for_search(msg)[:headers] ||= Imap::Mime.parse_headers(search_split(msg)[0])
      end

      # The named header's values, downcased once.
      def search_header_values(msg, name)
        values = parsed_for_search(msg)[:header_values] ||= {}
        values[name] ||= search_headers(msg)[name].to_a.map(&:downcase)
      end

      # The downcased text a TEXT ("text") or BODY ("body") substring
      # key searches.
      def search_haystack(msg, scope)
        parsed_for_search(msg)[scope] ||= (scope == "body" ? search_split(msg)[1] : msg[:raw].to_s).downcase
      end

      # The Date header as a Date, nil when it has none that parses.
      def search_sent_day(msg)
        parsed = parsed_for_search(msg)
        return parsed[:sent_day] if parsed.key?(:sent_day)

        value = search_headers(msg)["date"]&.first
        # StandardError: Date.parse raises RangeError too, and one
        # message's hostile header must not fail the mailbox's search.
        parsed[:sent_day] = begin
          value && Date.parse(value)
        rescue StandardError
          nil
        end
      end

      # RFC 5182: SAVE stores the matched UIDs as the "$" variable. When
      # combined with only MIN and/or MAX, just those messages are saved;
      # any other combination (or SAVE alone) saves the full result.
      def save_search_result(hits, opts)
        uids = hits.map(&:last) # ascending: mailbox order
        @saved_search =
          if (opts - %w[SAVE MIN MAX]).empty? && opts.intersect?(%w[MIN MAX])
            [ (uids.min if opts.include?("MIN")), (uids.max if opts.include?("MAX")) ].compact.uniq
          else
            uids
          end
      end

      # RFC 4731 "SEARCH RETURN (...)"; nil when absent (classic SEARCH).
      def parse_search_return(criteria)
        return nil unless criteria.first.is_a?(String) && criteria.first.casecmp?("RETURN")

        criteria.shift
        raise SearchSyntaxError, "SEARCH RETURN expects an option list" unless criteria.first == :lparen

        criteria.shift
        opts = []
        until criteria.first == :rparen
          raise SearchSyntaxError, "SEARCH RETURN expects an option list" if criteria.empty?

          opts << criteria.shift.to_s.upcase
        end
        criteria.shift
        unknown = opts - ESEARCH_OPTIONS
        raise SearchSyntaxError, "Unsupported SEARCH RETURN option #{echo_token(unknown.first)}" if unknown.any?

        opts.empty? ? %w[ALL] : opts
      end

      # RFC 4731: MIN/MAX/ALL are omitted when nothing matched; COUNT is
      # always present when requested. The TAG correlator is mandatory.
      def esearch_response(tag, ids, opts, uid_mode)
        parts = []
        parts << "MIN #{ids.min}" if opts.include?("MIN") && ids.any?
        parts << "MAX #{ids.max}" if opts.include?("MAX") && ids.any?
        parts << "COUNT #{ids.size}" if opts.include?("COUNT")
        parts << "ALL #{compress_set(ids)}" if opts.include?("ALL") && ids.any?
        # The tag is client-supplied: quoted/escaped (or a literal) so it
        # can't close the string early or forge response text.
        out = +"ESEARCH (TAG #{Imap::Mime.quote(tag)})"
        out << " UID" if uid_mode
        out << " " << parts.join(" ") if parts.any?
        out
      end

      # Collapses sorted ids into RFC sequence-set form: [1,2,3,5] -> "1:3,5".
      def compress_set(ids)
        ids.sort.slice_when { |a, b| b != a + 1 }
           .map { |run| run.size == 1 ? run.first.to_s : "#{run.first}:#{run.last}" }
           .join(",")
      end

      def parse_search_key(toks, uid_mode, depth = 0)
        raise SearchSyntaxError, "SEARCH key nested too deeply" if depth > MAX_SEARCH_DEPTH

        tok = toks.shift
        return nil if tok.nil?

        @search_key_count += 1
        raise SearchLimitError, "Too many search keys" if @search_key_count > MAX_SEARCH_KEYS

        if tok == :lparen
          keys = []
          keys << parse_search_key(toks, uid_mode, depth + 1) until toks.empty? || toks.first == :rparen
          toks.shift
          keys.compact!
          return SearchKey.new(keys.map(&:level).max || LEVEL_SNAPSHOT, ->(seq, msg) { keys.all? { |k| k.call(seq, msg) } })
        end
        return nil unless tok.is_a?(String)

        case tok.upcase
        when "ALL" then snapshot_key { |_seq, _msg| true }
        when "ANSWERED"   then flag_key("\\Answered")
        when "DELETED"    then flag_key("\\Deleted")
        when "DRAFT"      then flag_key("\\Draft")
        when "FLAGGED"    then flag_key("\\Flagged")
        when "SEEN"       then flag_key("\\Seen")
        when "UNANSWERED" then negate(flag_key("\\Answered"))
        when "UNDELETED"  then negate(flag_key("\\Deleted"))
        when "UNDRAFT"    then negate(flag_key("\\Draft"))
        when "UNFLAGGED"  then negate(flag_key("\\Flagged"))
        when "UNSEEN"     then negate(flag_key("\\Seen"))
        when "RECENT", "NEW" then snapshot_key { |_seq, _msg| false }
        when "OLD" then snapshot_key { |_seq, _msg| true }
        when "KEYWORD" then flag_key(search_string(toks))
        when "UNKEYWORD" then negate(flag_key(search_string(toks)))
        when "NOT"
          key = parse_search_key(toks, uid_mode, depth + 1)
          raise SearchSyntaxError, "NOT expects a search key" if key.nil?

          negate(key)
        when "OR"
          a = parse_search_key(toks, uid_mode, depth + 1)
          b = parse_search_key(toks, uid_mode, depth + 1)
          raise SearchSyntaxError, "OR expects two search keys" if a.nil? || b.nil?

          SearchKey.new([ a.level, b.level ].max, ->(seq, msg) { a.call(seq, msg) || b.call(seq, msg) })
        when "UID"
          set = toks.shift.to_s
          if set == "$"
            saved = search_memo(:saved) { @saved_search.to_set }
            snapshot_key { |_seq, msg| saved.include?(msg[:uid]) }
          else
            ranges = search_ranges(set, true)
            snapshot_key { |_seq, msg| !ranges.nil? && ranges_cover?(ranges, msg[:uid]) }
          end
        when "LARGER"  then column_key("size", (search_number(toks, "LARGER") + 1)..)
        when "SMALLER" then column_key("size", (...search_number(toks, "SMALLER")))
        when "SINCE"  then date_key(toks.shift, :since)
        when "BEFORE" then date_key(toks.shift, :before)
        when "ON"     then date_key(toks.shift, :on)
        when "SENTSINCE"  then sent_date_key(toks.shift, :since)
        when "SENTBEFORE" then sent_date_key(toks.shift, :before)
        when "SENTON"     then sent_date_key(toks.shift, :on)
        when "HEADER"
          name = search_string(toks)
          value = search_string(toks)
          header_key(name, value)
        when "FROM"    then header_key("from", search_string(toks))
        when "TO"      then header_key("to", search_string(toks))
        when "CC"      then header_key("cc", search_string(toks))
        when "BCC"     then header_key("bcc", search_string(toks))
        when "SUBJECT" then header_key("subject", search_string(toks))
        when "TEXT" then content_key(search_string(toks), "text")
        when "BODY"
          # Unlike TEXT, BODY matches the body only, never the header.
          content_key(search_string(toks), "body")
        when "OLDER"   then age_key(toks.shift, :older)
        when "YOUNGER" then age_key(toks.shift, :younger)
        when "SAVEDBEFORE" then saved_date_key(toks.shift, :before)
        when "SAVEDON"     then saved_date_key(toks.shift, :on)
        when "SAVEDSINCE"  then saved_date_key(toks.shift, :since)
        when "EMAILID"  then id_key("email_id", search_string(toks))
        when "THREADID" then id_key("thread_id", search_string(toks))
        when "MODSEQ"
          # Optional entry-name/entry-type prefix ("/flags/\Seen" all) is
          # accepted and ignored - flags share one modseq per message here.
          toks.shift(2) if toks.first.is_a?(String) && !toks.first.match?(/\A\d+\z/)
          value = toks.shift.to_s.to_i
          @condstore = true
          @search_modseq = true
          snapshot_key { |_seq, msg| (@modseqs[msg[:uid]] || 1) >= value }
        when "$"
          # SEARCHRES: the saved search result as a search key.
          saved = search_memo(:saved) { @saved_search.to_set }
          snapshot_key { |_seq, msg| saved.include?(msg[:uid]) }
        when /\A[\d*][\d,:*]*\z/
          ranges = search_ranges(tok, false)
          snapshot_key { |seq, _msg| !ranges.nil? && ranges_cover?(ranges, seq) }
        else
          raise SearchSyntaxError, "Unknown search key #{echo_token(tok.upcase)}"
        end
      end

      def snapshot_key(&fn)
        SearchKey.new(LEVEL_SNAPSHOT, fn)
      end

      def meta_key(&fn)
        SearchKey.new(LEVEL_META, fn)
      end

      # A key answered from the message's bytes, one per distinct +key+
      # (a repeat shares it); a command may hold MAX_SEARCH_RAW_KEYS.
      def raw_key(*key, &fn)
        search_memo(:raw, *key) do
          @search_raw_keys += 1
          raise SearchLimitError, "Too many search keys" if @search_raw_keys > MAX_SEARCH_RAW_KEYS

          SearchKey.new(LEVEL_RAW, fn)
        end
      end

      # The next token as a search string: bounded (MAX_SEARCH_STRING_BYTES).
      def search_string(toks)
        value = toks.shift.to_s
        raise SearchSyntaxError, "Search string too long" if value.bytesize > MAX_SEARCH_STRING_BYTES

        value
      end

      # The next token as the number +key+ takes.
      def search_number(toks, key)
        value = toks.shift
        raise SearchSyntaxError, "#{key} expects a number" unless value.is_a?(String) && value.match?(/\A\d{1,20}\z/)

        value.to_i
      end

      # +value+ as the store is to see it - UTF-8 - or nil for one no
      # store column can hold: a NUL, or bytes that are not UTF-8. Such a
      # value matches nothing there, and sending it only made the
      # database raise (and the error text, the whole value included,
      # was logged).
      def storable_string(value)
        text = value.dup.force_encoding(Encoding::UTF_8)
        text if text.valid_encoding? && !text.include?("\0")
      end

      def match_nothing
        snapshot_key { |_seq, _msg| false }
      end

      def negate(key)
        return nil if key.nil?

        SearchKey.new(key.level, ->(seq, msg) { !key.call(seq, msg) })
      end

      # Flags are grammar atoms and therefore case-insensitive (RFC 9051
      # formal-syntax rules): KEYWORD Custom1 matches a stored "custom1".
      # Read from the session's flag table - the snapshot is authoritative.
      def flag_key(flag)
        snapshot_key { |_seq, msg| (@flags[msg[:uid]] || msg[:flags] || []).any? { |f| f.casecmp?(flag) } }
      end

      # Size, date and id keys read one store column each. A store that
      # offers search_meta (see the store contract) answers them with one
      # query, so "SEARCH SINCE 1-Jan-1970" or "LARGER 0" over a large
      # mailbox costs a query, not a metadata walk of every message in
      # FETCH_META_BATCH batches - repeatable by anyone holding the
      # account's password. Stores without it take the metadata pass with
      # the same matcher applied per message. +value+ is an integer Range
      # (bytes, or epoch seconds; either end open) or an exact id string.
      def column_key(field, value)
        matcher = value.is_a?(Range) ? ->(v) { !v.nil? && value.cover?(v) } : ->(v) { v == value }
        unless @store.respond_to?(:search_meta)
          symbol = field.to_sym
          return meta_key { |_seq, msg| matcher.call(msg[symbol]) }
        end

        uids = pushdown_uids(:meta, field, value) { @store.search_meta(@selected[:mailbox_id], field, value) }
        snapshot_key { |_seq, msg| uids.call.include?(msg[:uid]) }
      end

      # EMAILID/THREADID (RFC 8474): an exact object id.
      def id_key(field, value)
        id = storable_string(value) or return match_nothing

        column_key(field, id)
      end

      # The epoch-second window a day comparison covers; the day's
      # boundaries are taken in +zone+ (:utc for INTERNALDATE, whose
      # search keys compare UTC dates, :local for SAVEDATE).
      def day_window(day, op, zone)
        start, finish = [ day, day + 1 ].map { |d| zone == :utc ? Time.utc(d.year, d.month, d.day) : d.to_time }.map(&:to_i)
        case op
        when :before then ...start
        when :on then start...finish
        else start..
        end
      end

      # BEFORE/ON/SINCE compare INTERNALDATE's UTC date (RFC 3501).
      def date_key(str, op)
        column_key("internal_date", day_window(parse_search_date(str), op, :utc))
      end

      # SENTBEFORE/SENTON/SENTSINCE compare against the Date: header
      # (RFC 3501), not INTERNALDATE, "disregarding time and timezone":
      # the date is taken as written in the header, never shifted to UTC.
      # Messages without a parseable Date header don't match.
      def sent_date_key(str, op)
        day = parse_search_date(str)
        raw_key(:sent, op, day) do |_seq, msg|
          sent_day = search_sent_day(msg)
          next false if sent_day.nil?

          case op
          when :since then sent_day >= day
          when :before then sent_day < day
          else sent_day == day
          end
        end
      end

      # date = date-day "-" date-month "-" date-year, the year four
      # digits (RFC 3501): strptime alone reads "1-Jan-99999", a date no
      # timestamp column holds.
      def parse_search_date(str)
        raise ArgumentError unless str.to_s.match?(/\A\d{1,2}-[A-Za-z]{3}-\d{4}\z/)

        Date.strptime(str.to_s, "%d-%b-%Y")
      rescue ArgumentError
        raise SearchSyntaxError, "Invalid date #{echo_token(str)}"
      end

      # SAVEDBEFORE/SAVEDON/SAVEDSINCE (RFC 8514) compare the date the
      # message entered the mailbox, disregarding time and timezone.
      def saved_date_key(str, op)
        column_key("saved_date", day_window(parse_search_date(str), op, :local))
      end

      # RFC 5032 OLDER/YOUNGER: message age in seconds vs INTERNALDATE.
      # OLDER n is an age of at least n seconds (INTERNALDATE <= now - n),
      # YOUNGER n an age of at most n.
      def age_key(str, op)
        seconds = begin
          Integer(str.to_s, 10)
        rescue ArgumentError
          raise SearchSyntaxError, "Invalid interval #{echo_token(str)}"
        end
        # No message is older than this many seconds (three centuries);
        # the clamp keeps the cutoff a time a column can be compared with.
        cutoff = Time.now.to_i - seconds.clamp(0, 10_000_000_000)
        column_key("internal_date", op == :older ? (..cutoff) : (cutoff..))
      end

      # Header fields the store can search from its own columns
      # (search_header in the store contract): FROM/TO/SUBJECT and their
      # HEADER <field> spellings. Everything else needs the raw header.
      PUSHDOWN_HEADERS = %w[from to subject].freeze

      def header_key(name, value)
        name = name.downcase
        value = value.downcase
        if PUSHDOWN_HEADERS.include?(name) && @store.respond_to?(:search_header) && value.match?(/[[:alnum:]]/)
          text = storable_string(value) or return match_nothing

          uids = pushdown_uids(:header, name, text) { @store.search_header(@selected[:mailbox_id], name, text) }
          return snapshot_key { |_seq, msg| uids.call.include?(msg[:uid]) }
        end

        raw_key(:header, name, value) do |_seq, msg|
          search_header_values(msg, name).any? { |v| holds?(v, value) }
        end
      end

      # TEXT/BODY. Pushed down to the store's indexed search when it offers
      # one (search_text in the store contract; word-level matching), so
      # the common "search my mail" case never ships raw bytes up to this
      # process. Queries an FTS index can't express (no word characters -
      # bare punctuation, the empty string) and stores without search_text
      # take the RFC-exact substring scan instead. A store search that
      # fails matches nothing, same as a failed fetch in search_hits.
      def content_key(value, scope)
        return substring_key(value, scope) unless @store.respond_to?(:search_text) && value.match?(/[[:alnum:]]/)

        text = storable_string(value) or return match_nothing

        uids = pushdown_uids(:text, scope, text) { @store.search_text(@selected[:mailbox_id], text, scope) }
        snapshot_key { |_seq, msg| uids.call.include?(msg[:uid]) }
      end

      # RFC 3501 TEXT/BODY semantics: case-insensitive substring over the
      # raw message (scope "text") or its body section (scope "body").
      def substring_key(value, scope)
        value = value.downcase
        raw_key(:substring, scope, value) { |_seq, msg| holds?(search_haystack(msg, scope), value) }
      end

      # Substring test for the raw path. The message and the client's
      # string each come in whatever encoding their source gave them;
      # two that cannot be compared as text (8-bit bytes on both sides,
      # different encodings) are compared as bytes.
      def holds?(haystack, needle)
        haystack.include?(needle)
      rescue Encoding::CompatibilityError
        haystack.b.include?(needle.b)
      end

      # -- QUOTA (RFC 2087 / RFC 9208) ---------------------------------------------

      # One quota root per account, named "" - every mailbox belongs to
      # it. Only the STORAGE resource exists, and SETQUOTA is refused:
      # quotas are the operator's to set, not the mail client's.

      def getquota(tag, args)
        root = args.shift
        return tagged(tag, "BAD GETQUOTA expects a quota root") unless root.is_a?(String)
        return tagged(tag, "NO No such quota root") unless root.empty?

        untagged %(QUOTA "" #{quota_resources})
        tagged tag, "OK GETQUOTA completed"
      end

      def getquotaroot(tag, args)
        name = mailbox_name_arg(tag, args.shift, "GETQUOTAROOT") or return
        return tagged(tag, "NO [NONEXISTENT] No such mailbox") if @store.status(@account_id, name)[:error]

        untagged %(QUOTAROOT #{Imap::Mime.quote(Imap::Utf7.encode(name))} "")
        untagged %(QUOTA "" #{quota_resources})
        tagged tag, "OK GETQUOTAROOT completed"
      end

      # STORAGE counts units of 1024 octets (RFC 2087), usage rounded up
      # so a nonzero byte count never reads as zero. An account without a
      # configured limit reports no resources - the root exists, nothing
      # is limited.
      def quota_resources
        result = @store.quota(@account_id)
        return "()" unless result[:limit_bytes]

        "(STORAGE #{(result[:used_bytes].to_i + 1023) / 1024} #{(result[:limit_bytes].to_i + 1023) / 1024})"
      end

      # -- APPEND ----------------------------------------------------------------

      def append(tag, args)
        name = mailbox_name_arg(tag, args.shift, "APPEND") or return
        message = args.pop
        return tagged(tag, "BAD APPEND expects a mailbox and message") unless message.is_a?(String)

        flags, date_epoch = parse_append_args(args)
        return tagged(tag, "BAD #{flags}") if flags.is_a?(String)
        return tagged(tag, "NO [LIMIT] APPEND failed: too many keywords on a message") if keywords_over_limit?(flags)

        result = @store.append(@account_id, name, message, flags, date_epoch)
        if result[:error]
          store_failure(tag, "APPEND", result)
        else
          # An APPEND into the selected mailbox must surface as an
          # untagged EXISTS (RFC 3501 §6.3.11) before the tagged OK.
          resync if @selected && @selected[:name].casecmp?(name)
          tagged tag, "OK [APPENDUID #{result[:uid_validity]} #{result[:uid]}] APPEND completed"
        end
      end

      APPEND_DATE_TIME = /\A\d{1,2}-[A-Za-z]{3}-\d{4} \d\d:\d\d:\d\d [+-]\d{4}\z/
      # Years 1 to 9998, so the date reads as four digits in any zone.
      APPEND_DATE_RANGE = (Time.utc(1).to_i..Time.utc(9998, 12, 31).to_i)

      # Parses APPEND's optional "(flags)" and date-time arguments (shared
      # with REPLACE). Returns [flags, date_epoch] or an error String -
      # junk or extra literals (unadvertised MULTIAPPEND) are errors.
      def parse_append_args(args)
        flags = []
        date_epoch = nil
        if (open_idx = args.index(:lparen))
          close_idx = args.index(:rparen) || args.length
          flags = parse_flag_list(args[(open_idx + 1)...close_idx].select { |a| a.is_a?(String) })
          return "Invalid flag list" if flags.nil?

          flags = flags.reject { |f| f == "\\Recent" }
          args = args[(close_idx + 1)..] || []
        end
        if (date_str = args.shift)
          # The RFC 3501 date-time, its year four digits: strptime alone
          # reads a year of 99999, which a store keeps and INTERNALDATE
          # then cannot express.
          return "Invalid APPEND date-time" unless date_str.to_s.strip.match?(APPEND_DATE_TIME)

          date_epoch = begin
            Time.strptime(date_str.to_s.strip, "%d-%b-%Y %H:%M:%S %z").to_i
          rescue ArgumentError
            return "Invalid APPEND date-time"
          end
          return "Invalid APPEND date-time" unless APPEND_DATE_RANGE.cover?(date_epoch)
        end
        return "Unexpected extra APPEND arguments" if args.any?

        [ flags, date_epoch ]
      end

      # RFC 8508 REPLACE: append the new message to the named mailbox and
      # remove the identified one from the selected mailbox, presented to
      # the client as one action (append first - the original MUST
      # survive a failed append).
      def replace(tag, args, uid_mode)
        return tagged(tag, "NO Mailbox is read-only") if @read_only

        id = args.shift
        return tagged(tag, "BAD REPLACE expects a single message id") unless id.is_a?(String) && id.match?(/\A\d+\z/)
        return tagged(tag, "BAD Message sequence number out of range") if bad_seq?(id, uid_mode)

        target = resolve_set(id, uid_mode)
        return tagged(tag, "NO No such message") unless target.length == 1

        name = mailbox_name_arg(tag, args.shift, "REPLACE") or return
        message = args.pop
        return tagged(tag, "BAD REPLACE expects a mailbox and message") unless message.is_a?(String)

        flags, date_epoch = parse_append_args(args)
        return tagged(tag, "BAD #{flags}") if flags.is_a?(String)
        return tagged(tag, "NO [LIMIT] REPLACE failed: too many keywords on a message") if keywords_over_limit?(flags)

        result = @store.append(@account_id, name, message, flags, date_epoch)
        return store_failure(tag, "REPLACE", result) if result[:error]

        untagged "OK [APPENDUID #{result[:uid_validity]} #{result[:uid]}] Replacement ready"

        uid = target.first.last
        @store.store_flags(@selected[:mailbox_id], [ uid ], "+", [ "\\Deleted" ])
        expunged = @store.expunge(@selected[:mailbox_id], [ uid ])
        @highest_modseq = expunged[:highest_modseq] if expunged[:highest_modseq]
        if @selected[:name].casecmp?(name)
          resync # one pass reports both the EXISTS and the removal
        else
          report_removed(expunged[:uids] || [])
        end
        tagged tag, "OK REPLACE completed"
      end

      # -- IDLE / resync -----------------------------------------------------------

      # How often an idling session re-checks the store for changes. The
      # store is the source of truth and other writers (delivery through
      # the Rails app, other sessions, possibly other daemon processes)
      # don't share this process, so polling it is the only complete
      # update source. Read per iteration through the settings schema, so
      # retuning applies even to IDLEs already in flight; a constant set
      # on the server class wins (the test seam - tests need sub-second
      # polls the integer schema can't express).
      def idle_poll_seconds
        if ImapServer.const_defined?(:IDLE_POLL_SECONDS, false)
          ImapServer.const_get(:IDLE_POLL_SECONDS, false)
        else
          Settings[:imap_idle_poll]
        end
      end

      # RFC 2177. The session blocks here pushing untagged updates (found
      # by polling resync) until the client sends DONE.
      def idle(tag)
        @idling = true
        @socket.write("+ idling\r\n")
        loop do
          if wait_readable(idle_poll_seconds)
            line = read_line
            return unless line
            return tagged(tag, "OK IDLE terminated") if line.chomp("\r\n").casecmp?("DONE")

            return tagged(tag, "BAD Expected DONE")
          end
          resync
          return if @logout
        end
      ensure
        @idling = false
      end

      # True when input is waiting, false on timeout. TLS can hold
      # decrypted bytes buffered past the raw fd, so check there first.
      def wait_readable(seconds)
        # The bounded reader may already hold the next line (on TLS it
        # reads ahead in blocks); sleeping on the socket would miss it.
        return true if @reader.buffered?
        return true if @socket.respond_to?(:pending) && @socket.pending.positive?

        !io_for(@socket).wait_readable(seconds).nil?
      end

      def selected_snapshot
        if @store.respond_to?(:refresh_mailbox)
          @store.refresh_mailbox(@account_id, @selected[:mailbox_id])
        else
          @store.select_mailbox(@account_id, @selected[:name])
        end
      end

      def selected_mailbox_gone
        @store.log(:info, "IMAP selected mailbox is gone, closing the session for #{@username} (#{peer_ip})")
        drop_snapshot
        untagged "BYE Selected mailbox no longer exists"
        @logout = true
      end

      # Refreshes the mailbox snapshot (on NOOP/CHECK and from the IDLE
      # loop) so clients learn about newly delivered or externally deleted
      # messages and flag changes made by other sessions.
      #
      # The snapshot is always the selected mailbox's own (audit
      # 2026-12-22 L35). It used to be looked up by name while every
      # command acts on the mailbox id: once another session renamed the
      # folder and created the name again, this one showed the new
      # mailbox's messages and deleted from the old one. A store with
      # refresh_mailbox answers by id, so a rename elsewhere is followed
      # (the name is updated); one without is asked by name and its
      # answer is used only if it is the same mailbox. When the mailbox
      # is gone - or the name now means another - the session ends with
      # BYE: there is no response that tells a client its selected
      # mailbox has been deleted, and a reconnect gives it a clean view.
      def resync
        return unless @selected

        result = selected_snapshot
        # A store fault: no news, try again at the next poll.
        return if result[:error] && result[:code] != :notfound
        return selected_mailbox_gone if result[:error] || result[:mailbox_id] != @selected[:mailbox_id]

        @selected[:name] = result[:name] if result[:name]
        old_flags = @flags
        new_uids = result[:messages].map(&:first)
        removed = @uids - new_uids
        added = new_uids - @uids

        if @qresync
          untagged "VANISHED #{compress_set(removed)}" if removed.any?
        else
          gone = removed.to_set
          @uids.each_with_index.to_a.reverse_each do |uid, idx|
            untagged "#{idx + 1} EXPUNGE" if gone.include?(uid)
          end
        end
        take_snapshot(result)
        untagged "#{@uids.length} EXISTS" if removed.any? || added.any?

        @uids.each_with_index do |uid, idx|
          next unless old_flags.key?(uid) && old_flags[uid].sort != @flags[uid].sort

          # RFC 7162: CONDSTORE-aware sessions get MODSEQ in every
          # unsolicited FETCH; QRESYNC sessions additionally get the UID.
          parts = []
          parts << "UID #{uid}" if @qresync
          parts << "FLAGS (#{@flags[uid].join(" ")})"
          parts << "MODSEQ (#{@modseqs[uid] || 1})" if @condstore
          untagged "#{idx + 1} FETCH (#{parts.join(" ")})"
        end
      end
    end
  end
end
