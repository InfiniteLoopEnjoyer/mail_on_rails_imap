# frozen_string_literal: true

require "net/imap"

# What a strict client makes of the server's replies: each response is
# read whole (literals by their declared length) and handed to net-imap's
# ResponseParser, which raises on anything outside the grammar - the
# oracle for audit 2026-12-22 M12, where one delivered header produced a
# BODYSTRUCTURE that client could not read.
module StrictClient
  # Sends the command and returns its responses, tagged one included, as
  # an array of complete response strings.
  def responses_to(client, tag, line)
    client.write("#{tag} #{line}\r\n")
    responses = []
    loop do
      response = +"".b
      loop do
        piece = client.gets("\r\n") or raise "connection closed mid-response"
        response << piece
        size = piece[/\{(\d+)\}\r\n\z/n, 1] or break
        response << client.read(size.to_i)
      end
      responses << response
      return responses if response.start_with?("#{tag} ")
    end
  end

  # The untagged FETCH responses to the command, each parsed strictly;
  # returns their attribute hashes. net-imap does not know PREVIEW (RFC
  # 8970), whose value is an nstring: it is read under RFC822.TEXT, an
  # nstring item the parser does know.
  def strict_fetch(client, tag, line)
    responses = responses_to(client, tag, line)
    assert_match(/\A#{tag} OK /, responses.last)
    responses[0..-2].map do |response|
      parsed = Net::IMAP::ResponseParser.new.parse(response.sub(/\A(\* \d+ FETCH \((?:UID \d+ )?)PREVIEW /n, '\1RFC822.TEXT '))
      assert_equal "FETCH", parsed.name, response
      parsed.data.attr
    end
  end
end
