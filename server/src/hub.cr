require "json"

module Halite
  # Fan-out hub for operator WebSocket connections. Handlers build event
  # payloads with JSON::Builder; the hub serializes once and sends to every
  # connected client, dropping sockets that fail.
  class Hub
    @sockets = [] of HTTP::WebSocket
    @mutex = Mutex.new

    def add(socket : HTTP::WebSocket) : Nil
      @mutex.synchronize { @sockets << socket }
    end

    def remove(socket : HTTP::WebSocket) : Nil
      @mutex.synchronize { @sockets.delete(socket) }
    end

    def size : Int32
      @mutex.synchronize { @sockets.size }
    end

    def broadcast(&) : Nil
      data = JSON.build { |json| yield json }
      dead = [] of HTTP::WebSocket
      @mutex.synchronize do
        @sockets.each do |socket|
          begin
            socket.send(data)
          rescue
            dead << socket
          end
        end
      end
      dead.each { |socket| remove(socket) }
    end
  end
end