require "json"

module Halite
  # Fan-out hub for operator WebSocket connections. Handlers build event
  # payloads with JSON::Builder; the hub serializes once and fans out to
  # every connected client.
  #
  # Slow-consumer policy: a broadcast must never block on a client's
  # socket. Every client gets a bounded event queue and its own sender
  # fiber; broadcast snapshots the client list under the mutex and hands
  # the serialized event to each queue WITHOUT blocking. A client whose
  # queue overflows (stopped reading) is dropped — its socket is closed
  # and the operator client reconnects (session state replays over REST).
  # Failed sends remove and close the socket, so fibers and descriptors
  # never linger.
  class Hub
    # Per-client event queue depth: bounds the memory a stalled client
    # can pin. Events are small JSON control lines.
    QUEUE_CAPACITY = 64

    # One connected operator client: a bounded event queue plus the
    # state its sender fiber needs. The queue (not the socket) is what
    # broadcast touches, so a stalled client can never block the hub or
    # its peers. Same deque + mutex + wake-token pattern as
    # WebhookDispatcher (bounded, non-blocking producers).
    private class Client
      getter socket : HTTP::WebSocket
      @queue = Deque(String).new
      @mutex = Mutex.new
      # Wake-up tokens for the sender fiber: one per empty -> non-empty
      # transition (unbounded, so push never blocks on the signal).
      @wake = Channel(Nil).new
      @closed = false

      def initialize(@socket)
      end

      # Non-blocking enqueue; false when the queue is full or the client
      # was removed (the caller drops the slow consumer).
      def push(data : String) : Bool
        wake = false
        @mutex.synchronize do
          return false if @closed || @queue.size >= QUEUE_CAPACITY
          @queue << data
          wake = @queue.size == 1
        end
        @wake.send(nil) if wake
        true
      end

      # Closes the queue: the sender fiber wakes, exits and closes the
      # socket. Idempotent.
      def close
        @mutex.synchronize { @closed = true }
        @wake.send(nil)
      end

      # The sender fiber's wait: blocks for the next event, nil once the
      # queue closed.
      def next_event : String?
        loop do
          @mutex.synchronize do
            return nil if @closed
            return @queue.shift unless @queue.empty?
          end
          @wake.receive
        end
      end
    end

    @clients = [] of Client
    @mutex = Mutex.new

    def add(socket : HTTP::WebSocket) : Nil
      client = Client.new(socket)
      @mutex.synchronize { @clients << client }
      spawn sender(client)
    end

    def remove(socket : HTTP::WebSocket) : Nil
      client = nil.as(Client?)
      @mutex.synchronize do
        if (index = @clients.index { |c| c.socket == socket })
          client = @clients.delete_at(index)
        end
      end
      client.try &.close
    end

    def size : Int32
      @mutex.synchronize { @clients.size }
    end

    def broadcast(&) : Nil
      data = JSON.build { |json| yield json }
      # Snapshot under the mutex; every blocking operation (the socket
      # send) lives on the per-client sender fiber, outside this lock.
      snapshot = @mutex.synchronize { @clients.dup }
      snapshot.each do |client|
        # A full queue means a stalled reader: drop the client instead
        # of queueing behind it (the slow-consumer policy above).
        remove(client.socket) unless client.push(data)
      end
    end

    # The per-client sender: drains the queue onto the socket. A failed
    # send removes the client (closing its socket); a closed queue exits
    # the same way, so fibers/descriptors never linger.
    private def sender(client : Client) : Nil
      while (data = client.next_event)
        begin
          client.socket.send(data)
        rescue
          remove(client.socket)
          break
        end
      end
      begin
        client.socket.close
      rescue
      end
    end
  end
end
