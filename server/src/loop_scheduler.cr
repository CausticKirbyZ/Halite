require "./db"
require "./models"

module Halite
  # TimeLoop scheduler (docs/protocol.md "TimeLoop"): a background fiber
  # that wakes every TICK, finds the active loops whose next iteration is
  # due, and enqueues those iterations as ordinary task rows (the
  # transactional half lives in Store#tick_loop). Each enqueued task is
  # broadcast on the event hub exactly like a REST-created task, so clients
  # see iterations stream into the Jobs table / agent console without
  # knowing a loop exists — the args.loop tag is what they render on.
  #
  # Loops persist in the database, so a server restart resumes them:
  # iterations that came due while the server was down drain over
  # successive ticks (Store#tick_loop caps one tick's work).
  class LoopScheduler
    TICK = 1.second

    def initialize(@store : Store)
      spawn do
        loop do
          sleep TICK
          begin
            tick
          rescue ex
            # A broken row (hand-edited junk in the DB) must not kill the
            # scheduler: log and move on to the next tick.
            Log.debug { "loop scheduler error: #{ex.message}" }
          end
        end
      end
    end

    # One tick: enqueue every due iteration of every due loop.
    private def tick : Nil
      @store.due_loops(Time.utc).each do |loop_row|
        @store.tick_loop(loop_row.id).each do |task|
          Halite.hub.broadcast do |b|
            b.object do
              b.field "type", "task_created"
              b.field "task" { task.to_json(b) }
            end
          end
        end
      end
    end
  end
end
