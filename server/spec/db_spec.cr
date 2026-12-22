require "./spec_helper"

describe Halite::Store do
  it "creates and finds agents" do
    store = Halite::Store.new(File.tempname("halite_spec"))
    agent = store.create_agent("lab-top", sleep_sec: 15, jitter_pct: 30, tags: "red")
    agent.id.size.should eq 16
    agent.key.size.should eq 32
    agent.status.should eq "active"

    found = store.agent(agent.id).not_nil!
    found.name.should eq "lab-top"
    found.key.should eq agent.key
    found.sleep.should eq 15
    found.jitter.should eq 30
    found.tags.should eq "red"
    found.pending_tasks.should eq 0
    found.os_info.should be_nil

    by_key = store.agent_by_key(agent.key).not_nil!
    by_key.id.should eq agent.id

    store.list_agents.size.should eq 1
    store.close
  end

  it "dispatches queued tasks oldest first" do
    store = Halite::Store.new(File.tempname("halite_spec"))
    agent = store.create_agent("a1")
    empty_args = JSON::Any.new({} of String => JSON::Any)
    t1 = store.create_task(agent.id, "shell", JSON::Any.new({"command" => JSON::Any.new("whoami")})).not_nil!
    t2 = store.create_task(agent.id, "sysinfo", empty_args).not_nil!

    batch = store.dispatch_tasks(agent.id, 1)
    batch.size.should eq 1
    batch.first.id.should eq t1.id
    batch.first.status.should eq "dispatched"
    batch.first.dispatched_at.should_not be_nil

    batch2 = store.dispatch_tasks(agent.id, 4)
    batch2.size.should eq 1
    batch2.first.id.should eq t2.id

    store.dispatch_tasks(agent.id, 4).should be_empty

    store.agent(agent.id).not_nil!.pending_tasks.should eq 0
    store.create_task(agent.id, "sleep", empty_args)
    store.agent(agent.id).not_nil!.pending_tasks.should eq 1
    store.close
  end

  it "ticks TimeLoops (burst cap, done flip, stop)" do
    store = Halite::Store.new(File.tempname("halite_spec"))
    agent = store.create_agent("loops")
    args = JSON::Any.new({"command" => JSON::Any.new("whoami")} of String => JSON::Any)

    # Burst loop (interval 0): every iteration is due at once, but one
    # tick caps the enqueues — the rest drain over successive ticks.
    loop_row = store.create_loop(agent.id, "shell", args, 100_i64, 0_i64).not_nil!
    loop_row.iteration.should eq 0_i64
    loop_row.status.should eq "active"

    batch = store.tick_loop(loop_row.id, 64)
    batch.size.should eq 64
    batch.each_with_index do |task, i|
      task.type.should eq "shell"
      tag = task.args["loop"]
      tag["id"].as_i64.should eq loop_row.id
      tag["iteration"].as_i.should eq i + 1
      tag["total"].as_i.should eq 100
    end
    # The loop row stays active until the LAST iteration is enqueued.
    store.loop_row(loop_row.id).not_nil!.status.should eq "active"
    store.loop_row(loop_row.id).not_nil!.iteration.should eq 64_i64

    # The second tick drains the remainder and flips the loop to done.
    store.tick_loop(loop_row.id, 64).size.should eq 36
    finished = store.loop_row(loop_row.id).not_nil!
    finished.status.should eq "done"
    finished.iteration.should eq 100_i64

    # A done loop has nothing left to enqueue; an unknown id is a no-op.
    store.tick_loop(loop_row.id).should be_empty
    store.tick_loop(999_999_i64).should be_empty

    # Stop: the first iteration is due immediately and stays enqueued;
    # stopping the loop blocks every later one.
    stopped = store.create_loop(agent.id, "shell", args, 5_i64, 3600_i64).not_nil!
    store.tick_loop(stopped.id).size.should eq 1
    store.stop_loop(stopped.id).not_nil!.status.should eq "stopped"
    store.tick_loop(stopped.id).should be_empty
    store.list_tasks(agent_id: agent.id, limit: 200).size.should eq 101

    # Loops cascade away with their agent.
    store.delete_agent(agent.id).should be_true
    store.list_loops(agent_id: agent.id).should be_empty
    store.close
  end

  it "records results once; late deltas for done tasks append" do
    store = Halite::Store.new(File.tempname("halite_spec"))
    agent = store.create_agent("a2")
    task = store.create_task(agent.id, "shell", JSON::Any.new({} of String => JSON::Any)).not_nil!
    store.dispatch_tasks(agent.id, 4)

    pair = store.record_result(task.id, agent.id, "done", 0, "output", "", nil).not_nil!
    pair[:task].status.should eq "done"
    pair[:task].completed_at.should_not be_nil
    pair[:result].stdout.should eq "output"
    pair[:result].exit_code.should eq 0

    # A late result for an already-done task also lands (the keylogger's
    # auto-flush reports deltas against the id of the task that STARTED
    # capture, long after it completed): the task row stays done and the
    # new result row becomes the task's latest.
    delta = store.record_result(task.id, agent.id, "done", 0, "delta", "", nil).not_nil!
    delta[:task].status.should eq "done"
    delta[:result].stdout.should eq "delta"
    store.result_for_task(task.id).not_nil!.stdout.should eq "delta"

    # A task that already failed is final: no late results for it.
    task2 = store.create_task(agent.id, "kill", JSON::Any.new({} of String => JSON::Any)).not_nil!
    store.record_result(task2.id, agent.id, "failed", nil, "", "boom", nil).not_nil!
    store.record_result(task2.id, agent.id, "done", 0, "output", "", nil).should be_nil

    store.record_result(999_999_i64, agent.id, "done", 0, "", "", nil).should be_nil
    store.close
  end

  it "updates and deletes agents" do
    store = Halite::Store.new(File.tempname("halite_spec"))
    agent = store.create_agent("tmp")
    store.create_task(agent.id, "kill", JSON::Any.new({} of String => JSON::Any))

    updated = store.update_agent(agent.id, notes: "test box", status: "killed", sleep_sec: 60).not_nil!
    updated.notes.should eq "test box"
    updated.status.should eq "killed"
    updated.sleep.should eq 60
    updated.name.should eq "tmp"

    store.delete_agent(agent.id).should be_true
    store.agent(agent.id).should be_nil
    # Tasks cascade away with the agent.
    store.list_tasks(agent_id: agent.id).should be_empty
    store.delete_agent(agent.id).should be_false
    store.close
  end

  it "validates API tokens" do
    store = Halite::Store.new(File.tempname("halite_spec"))
    store.ensure_token("abc123")
    store.valid_token?("abc123").should be_true
    store.valid_token?(" abc123 ").should be_true
    store.valid_token?("nope").should be_false
    store.valid_token?(nil).should be_false
    store.valid_token?("").should be_false
    store.close
  end

  it "logs and lists events" do
    store = Halite::Store.new(File.tempname("halite_spec"))
    agent = store.create_agent("ev")
    store.log_event(agent.id, "task_complete", JSON::Any.new({"task_id" => JSON::Any.new(1_i64)}))
    store.log_event(nil, "agent_created", JSON::Any.new({} of String => JSON::Any))

    events = store.list_events(limit: 10)
    events.size.should eq 2
    events.first.kind.should eq "agent_created" # newest first
    store.list_events(agent_id: agent.id).size.should eq 1
    store.close
  end

  it "records persistent session state (console, ps, listings, cwd)" do
    store = Halite::Store.new(File.tempname("halite_spec"))
    agent = store.create_agent("sess")
    empty_args = JSON::Any.new({} of String => JSON::Any)

    # Console transcript: dispatch + result lines, oldest first.
    store.session_log(agent.id, 1, "dispatched task #1 (ps)")
    store.session_log(agent.id, 1, "task #1 (ps) done:\npid ppid name")

    # Process snapshots: every ps row is kept, but the session only
    # serves the newest (reconstruction takes the latest snapshot).
    ps1 = store.create_task(agent.id, "ps", empty_args).not_nil!
    store.session_log_process(agent.id, ps1.id, ps1.created_at, "old snapshot")
    ps2 = store.create_task(agent.id, "ps", empty_args).not_nil!
    store.session_log_process(agent.id, ps2.id, ps2.created_at, "new snapshot")

    # Directory listings: chronological rows for the SAME folder — the
    # replay applies them oldest-first so the newest data wins.
    old_listing = JSON::Any.new({
      "path"    => JSON::Any.new("C:\\Users"),
      "entries" => JSON::Any.new([] of JSON::Any),
    })
    new_listing = JSON::Any.new({
      "path"    => JSON::Any.new("C:\\Users"),
      "entries" => JSON::Any.new([] of JSON::Any),
    })
    dir1 = store.create_task(agent.id, "enum_dir",
      JSON::Any.new({"path" => JSON::Any.new("C:\\Users")})).not_nil!
    store.session_log_listing(agent.id, "C:\\Users", dir1.id, dir1.created_at, old_listing.to_json)
    dir2 = store.create_task(agent.id, "enum_dir",
      JSON::Any.new({"path" => JSON::Any.new("C:\\Users")})).not_nil!
    store.session_log_listing(agent.id, "C:\\Users", dir2.id, dir2.created_at, new_listing.to_json)

    # Working directory: the last cd wins.
    store.session_set_cwd(agent.id, "C:\\temp")
    store.session_set_cwd(agent.id, "C:\\Users\\op")

    session = store.session(agent.id).not_nil!
    session.agent_id.should eq agent.id
    session.console.size.should eq 2
    session.console.first.text.should eq "dispatched task #1 (ps)"
    session.console.last.text.should contain "pid ppid name"
    session.process.not_nil!.stdout.should eq "new snapshot"
    session.listings.size.should eq 2
    session.listings.map(&.task_id).should eq [dir1.id, dir2.id] # oldest first
    session.listings.map(&.path).should eq ["C:\\Users", "C:\\Users"]
    session.cwd.should eq "C:\\Users\\op"

    # The console transcript keeps the newest CONSOLE_MAX_LINES rows.
    (Halite::Store::CONSOLE_MAX_LINES + 5).times do |i|
      store.session_log(agent.id, 1, "line #{i}")
    end
    capped = store.session(agent.id).not_nil!.console
    capped.size.should eq Halite::Store::CONSOLE_MAX_LINES
    capped.last.text.should eq "line #{Halite::Store::CONSOLE_MAX_LINES + 4}"

    # Deleting the agent cascades its session state away.
    store.delete_agent(agent.id).should be_true
    store.session(agent.id).should be_nil
    store.close
  end

  it "serves no session for unknown agents" do
    store = Halite::Store.new(File.tempname("halite_spec"))
    store.session("deadbeefdeadbeef").should be_nil
    store.close
  end
end