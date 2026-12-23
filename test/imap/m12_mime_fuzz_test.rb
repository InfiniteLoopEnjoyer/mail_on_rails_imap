# frozen_string_literal: true

require "test_helper"
require "net/imap"
require "mail_on_rails/imap/mime"

# Audit 2026-12-22 M12: a bounded run of the reviewer's hostile-mail fuzz.
# Each generated message is rendered the way FETCH renders it (ENVELOPE,
# BODY, BODYSTRUCTURE, PREVIEW, a spread of BODY[...] sections) and every
# rendering is read back with net-imap's strict ResponseParser. The MIME
# code may not raise, and a client may not meet a response it cannot
# parse or one that reads as anything but a single FETCH. Before the fix
# this run met empty "()" language lists, NULs inside quoted strings and
# literal media subtypes.
class M12MimeFuzzTest < Minitest::Test
  Mime = MailOnRails::Imap::Mime

  ROUNDS = 1_500
  SEED = 20_261_222

  NASTY = [
    "\"", "\\", "\r", "\n", "\r\n", "\0", "\t", "\x7f", "\x1b", "\xff", "\xc3\xa9", "{5}", "{5}\r\nAAAAA", "{3+}",
    ")", "(", ") * 99 EXPUNGE", "\r\n* 99 EXPUNGE\r\n", "\"\r\n* BYE gotcha\r\n", "\\\"", "NIL", " ", ";", "=", ",",
    "<", ">", "@", ":", "[", "]", "%", "*", "&", "=?utf-8?q?=0D=0A*_1_EXPUNGE?=",
    "a" * 510, "a" * 511, "a" * 512, "a" * 513, "\"" * 300, "\\" * 300, "\u00e9" * 100, "\xe2\x80\xa8"
  ].map(&:b).freeze
  WORDS = %w[text plain html multipart mixed alternative message rfc822 application octet-stream attachment inline
             filename name charset boundary utf-8 us-ascii base64 quoted-printable 7bit 8bit binary x].freeze
  ADDRESS_HEADERS = %w[From To Cc Bcc Sender Reply-To].freeze
  TEXT_HEADERS = %w[Subject Date Message-ID In-Reply-To References].freeze
  PART_HEADERS = %w[Content-ID Content-Description Content-Transfer-Encoding Content-Disposition Content-Language
                    Content-Location Content-MD5].freeze
  SECTIONS = [ "1", "2", "1.1", "1.MIME", "1.HEADER", "1.TEXT", "HEADER", "TEXT", "2.1.HEADER", "1.1.1.1",
               "HEADER.FIELDS (SUBJECT FROM X)", "HEADER.FIELDS.NOT (SUBJECT)" ].freeze

  def setup
    @random = Random.new(SEED)
  end

  def pick(list) = list[@random.rand(list.size)]
  def chance(probability) = @random.rand < probability

  def junk(max = 3)
    Array.new(@random.rand(1..max)) { chance(0.5) ? pick(NASTY) : pick(WORDS) }.join(chance(0.3) ? " " : "")
  end

  def param
    "#{chance(0.8) ? pick(WORDS) : junk(1)}#{pick([ "=", " = ", "*=", "*0*=", "=" ])}#{chance(0.5) ? "\"#{junk}\"" : junk(2)}"
  end

  def content_type(depth)
    kind = @random.rand
    if kind < 0.35 && depth < 6
      boundary = chance(0.7) ? "b#{depth}#{@random.rand(9)}" : junk(2)
      subtype = pick(%w[mixed alternative related digest] + [ junk(1) ])
      [ "Content-Type: multipart/#{subtype}; boundary=\"#{boundary}\"#{"; #{param}" if chance(0.3)}\r\n", :multi, boundary ]
    elsif kind < 0.45 && depth < 6
      [ "Content-Type: message/rfc822\r\n", :rfc822, nil ]
    elsif kind < 0.9
      type = pick(%w[text application image] + [ junk(1) ])
      subtype = pick(%w[plain html pdf] + [ junk(1) ])
      [ "Content-Type: #{type}/#{subtype}#{Array.new(@random.rand(0..3)) { "; #{param}" }.join}\r\n", :leaf, nil ]
    else
      [ chance(0.5) ? "" : "Content-Type: #{junk(4)}\r\n", :leaf, nil ]
    end
  end

  def entity(depth = 0, top: false)
    head = +"".b
    if top || chance(0.3)
      ADDRESS_HEADERS.each do |name|
        next unless chance(0.6)

        addresses = Array.new(@random.rand(1..3)) { chance(0.5) ? "#{junk(2)} <#{junk(1)}@#{junk(1)}>" : junk(3) }
        head << "#{name}: #{addresses.join(", ")}\r\n".b
      end
      TEXT_HEADERS.each { |name| head << "#{name}: #{junk(4)}\r\n".b if chance(0.7) }
    end
    line, kind, boundary = content_type(depth)
    head << line.b
    PART_HEADERS.each do |name|
      next unless chance(0.35)

      head << if name == "Content-Disposition" && chance(0.6)
        "#{name}: #{pick(%w[attachment inline] + [ junk(1) ])}; #{param}\r\n".b
      else
        "#{name}: #{junk(4)}\r\n".b
      end
    end
    head << " #{junk(3)}\r\n".b if chance(0.2) # a folded continuation
    body =
      case kind
      when :multi
        parts = Array.new(@random.rand(0..4)) { "--#{boundary}\r\n".b + entity(depth + 1) + "\r\n".b }
        parts.join + (chance(0.8) ? "--#{boundary}--\r\n" : "").b
      when :rfc822 then entity(depth + 1, top: true)
      else Array.new(@random.rand(0..5)) { junk(5) + pick([ "\r\n", "\n", "" ]) }.join
      end
    head + (chance(0.95) ? "\r\n" : "").b + body.b
  end

  # item name => the text FETCH would send after it.
  def renderings(raw)
    part = Mime.parse(raw)
    SECTIONS.each { |section| Mime.section(part, section) }
    {
      "ENVELOPE" => Mime.envelope(part),
      "BODY" => Mime.bodystructure(part),
      "BODYSTRUCTURE" => Mime.bodystructure(part, extended: true),
      # net-imap does not know PREVIEW; RFC822.TEXT is an nstring too.
      "RFC822.TEXT" => Mime.quote(Mime.preview(part))
    }
  end

  def test_no_generated_message_renders_outside_the_grammar
    problems = []
    ROUNDS.times do |round|
      raw = entity(0, top: true)
      begin
        renderings(raw).each do |name, text|
          refute_includes text.b, "\0".b, "round #{round}: NUL in #{name}"
          wire = "* 1 FETCH (#{name} ".b + text.b + ")\r\n".b
          parsed = Net::IMAP::ResponseParser.new.parse(wire)
          next if parsed.name == "FETCH" && parsed.data.seqno == 1 && parsed.data.attr.keys == [ name ]

          problems << "round #{round}: #{name} parsed as #{parsed.inspect[0, 120]}"
        end
      rescue Net::IMAP::ResponseParseError, StandardError, SystemStackError => e
        raise if e.is_a?(Minitest::Assertion)

        problems << "round #{round}: #{e.class}: #{e.message[0, 120]}"
      end
    end

    assert_empty problems.first(5), "#{problems.length} of #{ROUNDS} messages (seed #{SEED})"
  end
end
