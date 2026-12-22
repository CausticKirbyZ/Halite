require "http/client"
require "json"
require "log"
require "uri"
require "./db"
require "./models"

module Halite
  # One event headed for webhook delivery. *kind* is one of WEBHOOK_EVENT_
  # KINDS; *agent_id*/*subject* are context for the {agent}/{name}
  # placeholders and the webhook_failed audit row (subject is the display
  # name: agent name, username, listener name); *detail* is the event's
  # structured payload (rendered by the {detail} placeholder and by
  # #summarize). The detail keys per kind are set by the emit sites
  # (routes.cr / server.cr); summarize() knows their shape.
  struct WebhookEvent
    getter kind : String
    getter agent_id : String?
    getter subject : String?
    getter detail : JSON::Any
    getter at : Time

    def initialize(@kind, @agent_id = nil, @subject = nil,
                   @detail = JSON::Any.new({} of String => JSON::Any), @at = Time.utc)
    end
  end

  # Async webhook delivery: .emit hands an event to a bounded queue (a
  # deque behind a mutex, capacity QUEUE_CAPACITY — overflow events are
  # dropped and counted) and a single worker fiber drains it, POSTing each
  # event to every enabled, subscribed webhook. Emission happens on request
  # and check-in fibers and must never block them: queueing is a
  # mutex-guarded append, the network I/O lives on the worker.
  #
  # Per webhook: HTTP POST with a WEBHOOK_TIMEOUT cap per phase, one retry
  # on failure (transport error or non-2xx status), JSON body rendered from
  # the row's template (NULL = the Discord-compatible default). A webhook
  # that still fails is recorded as an `events` row (kind "webhook_failed")
  # so it shows up in the client's event log; successful deliveries are
  # not event-logged.
  class WebhookDispatcher
    QUEUE_CAPACITY  = 256
    WEBHOOK_TIMEOUT = 5.seconds
    USER_AGENT      = "halite-webhooks/1.0"

    # Default body template (Discord-compatible): rendered through the same
    # placeholder machinery as custom templates.
    DEFAULT_TEMPLATE = JSON.parse(%({"content": "<halite> {event}: {summary}"}))

    # A {placeholder} inside template strings. {detail} additionally
    # inserts as a raw JSON value when it is the whole string (see
    # .render_json); anywhere else every placeholder becomes a string.
    PLACEHOLDER = /\{(\w+)\}/

    @queue : Deque(WebhookEvent)
    @mutex = Mutex.new
    @dropped = 0
    # Unbounded wake-up tokens: one per "queue went from empty to
    # non-empty" transition (see #emit). Unbounded so emit never blocks on
    # the signal itself.
    @signal : Channel(Nil)
    @fiber : Fiber

    def initialize(@store : Store)
      @queue = Deque(WebhookEvent).new
      @signal = Channel(Nil).new
      @fiber = spawn do
        loop do
          @signal.receive
          loop do
            event = dequeue
            break unless event
            begin
              deliver(event)
            rescue ex
              # A broken row (hand-edited junk in the DB) must not kill the
              # worker: log and move on to the next event.
              Log.debug { "webhook delivery error: #{ex.message}" }
            end
          end
        end
      end
    end

    # How many events were dropped because the queue was full (debugging
    # aid: a persistently growing count means deliveries are slower than
    # the event rate).
    getter dropped : Int32

    # Queues *event* for delivery. Never blocks (the queue is bounded;
    # overflow is dropped and counted), so it is safe on the request and
    # check-in paths.
    def emit(kind : String, agent_id : String? = nil, subject : String? = nil,
             detail : JSON::Any? = nil) : Nil
      event = WebhookEvent.new(
        kind: kind, agent_id: agent_id, subject: subject,
        detail: detail || JSON::Any.new({} of String => JSON::Any),
      )
      wake = false
      @mutex.synchronize do
        if @queue.size >= QUEUE_CAPACITY
          @dropped += 1
        else
          @queue << event
          # Only the empty -> non-empty transition needs a wake-up token;
          # a worker already draining the queue will see the append anyway
          # (its drain loop re-checks until the queue is empty).
          wake = @queue.size == 1
        end
      end
      @signal.send(nil) if wake
    end

    # Synchronous single delivery for POST .../settings/webhooks/:id/test:
    # ignores *enabled* and the events filter (an explicit operator
    # request), makes one attempt (no retry) and records nothing. Returns
    # the response status (nil on a transport error) and the error message.
    def deliver_sample(webhook : Webhook) : NamedTuple(status: Int32?, error: String?)
      event = WebhookEvent.new(
        kind: "test",
        subject: "Halite",
        detail: JSON::Any.new({"test" => JSON::Any.new(true)}),
      )
      attempt(webhook.url, render_body(webhook, event, placeholder_values(event)))
    end

    # ---------------------------------------------------------------- internals

    private def dequeue : WebhookEvent?
      @mutex.synchronize { @queue.shift? }
    end

    # Delivers *event* to every enabled, subscribed webhook, in row order.
    private def deliver(event : WebhookEvent) : Nil
      values = placeholder_values(event)
      @store.list_webhooks.each do |hook|
        next unless hook.enabled
        next unless subscribed?(hook, event.kind)
        begin
          deliver_to(hook, event, values)
        rescue ex
          Log.debug { "webhook #{hook.name} delivery error: #{ex.message}" }
        end
      end
    end

    # POSTs *body* to one webhook: one attempt, then one retry on failure
    # (transport error or non-2xx); a still-failing delivery is recorded as
    # a webhook_failed audit row.
    private def deliver_to(hook : Webhook, event : WebhookEvent, values : Hash(String, String)) : Nil
      body = render_body(hook, event, values)
      result = attempt(hook.url, body)
      if failed?(result[:status], result[:error])
        result = attempt(hook.url, body)
        if failed?(result[:status], result[:error])
          @store.log_event(event.agent_id, "webhook_failed", JSON::Any.new({
            "webhook" => JSON::Any.new(hook.name),
            "webhook_id" => JSON::Any.new(hook.id),
            "url" => JSON::Any.new(hook.url),
            "event" => JSON::Any.new(event.kind),
            "error" => JSON::Any.new(result[:error] || "HTTP #{result[:status]}"),
          }))
        end
      end
    end

    private def failed?(status : Int32?, error : String?) : Bool
      return false if error.nil? && status && (200..299).includes?(status)
      true
    end

    # Per-webhook subscription check: NULL/empty events = every kind.
    private def subscribed?(hook : Webhook, kind : String) : Bool
      csv = hook.events
      return true if csv.nil? || csv.strip.empty?
      csv.split(',').map(&.strip).includes?(kind)
    end

    # One POST attempt: the response status (nil on a transport error or
    # timeout) plus the error message. Connect/read/write are each capped
    # at WEBHOOK_TIMEOUT.
    private def attempt(url : String, body : String) : NamedTuple(status: Int32?, error: String?)
      client : HTTP::Client? = nil
      status = nil.as(Int32?)
      error = nil.as(String?)
      begin
        uri = URI.parse(url)
        client = HTTP::Client.new(uri)
        client.connect_timeout = WEBHOOK_TIMEOUT
        client.read_timeout = WEBHOOK_TIMEOUT
        client.write_timeout = WEBHOOK_TIMEOUT
        response = client.post(uri.request_target,
          headers: HTTP::Headers{"Content-Type" => "application/json", "User-Agent" => USER_AGENT},
          body: body)
        status = response.status_code
      rescue ex : IO::Error | URI::Error
        error = ex.message || ex.class.to_s
      ensure
        client.try &.close
      end
      {status: status, error: error}
    end

    # Placeholder values for one event (computed once, shared across all
    # of its webhooks).
    private def placeholder_values(event : WebhookEvent) : Hash(String, String)
      {
        "event" => event.kind,
        "agent" => event.agent_id || "-",
        "name" => event.subject || "-",
        "time" => event.at.to_rfc3339,
        "summary" => summarize(event),
        "detail" => event.detail.to_json,
      }
    end

    # Human-readable one-liner for the default template's {summary} (and
    # for webhook_failed rows).
    private def summarize(event : WebhookEvent) : String
      detail = event.detail.as_h? || {} of String => JSON::Any
      text = ->(key : String) { detail[key]?.try &.as_s? || "?" }
      case event.kind
      when "agent_registered"
        "agent #{text.call("name")} (#{text.call("agent_id")}) registered from #{text.call("ip")}"
      when "agent_checkin"
        "agent #{event.subject || text.call("agent_id")} checked in via #{text.call("listener_id")}"
      when "task_complete", "task_failed"
        verb = event.kind == "task_complete" ? "completed" : "failed"
        "task ##{detail["task_id"]?.try &.as_i? || "?"} (#{text.call("task_type")}) #{verb} on agent #{event.subject || "?"}"
      when "listener_bind_error"
        "listener #{event.subject || text.call("listener_id")} failed to bind: #{text.call("error")}"
      when "user_login"
        "user #{text.call("username")} logged in from #{text.call("ip")}"
      when "user_login_failed"
        "failed login for #{text.call("username")} from #{text.call("ip")}"
      when "test"
        "sample delivery from Halite"
      else
        event.kind
      end
    end

    # Renders the webhook's body template (NULL = DEFAULT_TEMPLATE) with
    # the event's placeholder values. A string that is exactly "{detail}"
    # inserts the detail object as a raw JSON value; everywhere else
    # placeholders are substituted as strings — the JSON builder takes care
    # of escaping.
    private def render_body(hook : Webhook, event : WebhookEvent, values : Hash(String, String)) : String
      template =
        if (raw = hook.template)
          JSON.parse(raw)
        else
          DEFAULT_TEMPLATE
        end
      render_json(template, values, event.detail).to_json
    end

    private def render_json(value : JSON::Any, values : Hash(String, String), detail : JSON::Any) : JSON::Any
      if (text = value.as_s?)
        return detail if text.strip == "{detail}"
        return JSON::Any.new(text.gsub(PLACEHOLDER) { |match| values[match[1..-2]]? || match })
      end
      if (hash = value.as_h?)
        rendered = {} of String => JSON::Any
        hash.each { |key, val| rendered[key] = render_json(val, values, detail) }
        return JSON::Any.new(rendered)
      end
      if (array = value.as_a?)
        return JSON::Any.new(array.map { |val| render_json(val, values, detail) })
      end
      value
    end
  end
end