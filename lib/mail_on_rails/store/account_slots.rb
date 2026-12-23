# frozen_string_literal: true

module MailOnRails
  module Store
    # A counting semaphore per key: at most +limit+ blocks run at once
    # for one key, further callers wait their turn. ImapBackend keys it
    # by account, so the sessions of one account can hold only that many
    # of the process's database connections between them (see
    # ImapBackend::ACCOUNT_STORE_CALLS). A waiter holds no connection.
    class AccountSlots
      def initialize(limit)
        @limit = limit
        @mutex = Mutex.new
        @freed = ConditionVariable.new
        @held = Hash.new(0)
      end

      def hold(key)
        acquired = false
        @mutex.synchronize do
          @freed.wait(@mutex) while @held[key] >= @limit
          @held[key] += 1
          acquired = true
        end
        yield
      ensure
        release(key) if acquired
      end

      # Slots in use for +key+ right now.
      def held(key)
        @mutex.synchronize { @held.fetch(key, 0) }
      end

      private

      def release(key)
        @mutex.synchronize do
          @held[key] -= 1
          @held.delete(key) unless @held[key].positive?
          @freed.broadcast
        end
      end
    end
  end
end
