require "./spec_helper"
require "../src/models"

# Listener/Agent mix in JSON::Serializable / YAML::Serializable so rows
# round-trip through the JSON/YAML forms the API and config file speak;
# DB::Serializable maps their database rows by column name. These specs pin
# both directions.
def build_listener(kind : String = "http", domain : String? = nil,
                   sleep : Int32 = 30, jitter : Int32 = 20)
  Halite::Listener.new(
    id: "abc123", name: "main", host: "127.0.0.1", port: 4444,
    sleep: sleep, jitter: jitter, enabled: true, notes: "n",
    created_at: "2026-01-01T00:00:00Z", kind: kind, domain: domain
  )
end

def build_agent(listener_id : String? = nil, pending_tasks : Int32 = 0)
  Halite::Agent.new(
    id: "ag1", name: "box", key: "k" * 32, status: "active", tags: "red",
    notes: "note", hostname: "BOX-1", username: "root", ip: "10.0.0.2",
    os_info: JSON.parse(%({"os": "linux"})),
    first_seen: "2026-01-01T00:00:00Z", last_seen: "2026-01-02T00:00:00Z",
    sleep: 30, jitter: 20, listener_id: listener_id, pending_tasks: pending_tasks
  )
end

describe Halite::Listener do

  it "round-trips through JSON" do
    listener = build_listener
    parsed = Halite::Listener.from_json(listener.to_json)
    parsed.id.should eq "abc123"
    parsed.name.should eq "main"
    parsed.host.should eq "127.0.0.1"
    parsed.port.should eq 4444
    parsed.sleep.should eq 30
    parsed.jitter.should eq 20
    parsed.enabled.should be_true
    parsed.notes.should eq "n"
    parsed.created_at.should eq "2026-01-01T00:00:00Z"
    parsed.kind.should eq "http"
    parsed.domain.should be_nil
    parsed.agent_count.should eq 0
    parsed.payload_count.should eq 0
  end

  it "emits null for a nil domain (wire compatibility)" do
    json = build_listener.to_json
    json.should contain %("domain":null)

    dns = build_listener(kind: "dns", domain: "cb.example")
    parsed = Halite::Listener.from_json(dns.to_json)
    parsed.kind.should eq "dns"
    parsed.domain.should eq "cb.example"
  end

  it "round-trips through YAML" do
    listener = build_listener(kind: "dns", domain: "cb.example", sleep: 45, jitter: 5)
    parsed = Halite::Listener.from_yaml(listener.to_yaml)
    parsed.id.should eq listener.id
    parsed.name.should eq listener.name
    parsed.host.should eq listener.host
    parsed.port.should eq listener.port
    parsed.sleep.should eq 45
    parsed.jitter.should eq 5
    parsed.enabled.should eq listener.enabled
    parsed.notes.should eq listener.notes
    parsed.created_at.should eq listener.created_at
    parsed.kind.should eq "dns"
    parsed.domain.should eq "cb.example"
  end

  it "still appends runtime fields through the to_json block" do
    listener = build_listener
    text = JSON.build { |b| listener.to_json(b) { b.field "listening", true } }
    parsed = JSON.parse(text)
    parsed["listening"].as_bool.should be_true
    parsed["id"].as_s.should eq "abc123"
    parsed["domain"].raw.should be_nil
  end
end

describe Halite::Agent do
  it "round-trips through JSON, key included" do
    agent = build_agent
    # The macro serializer covers every field; the hand-written wire
    # to_json shadows it for 1-arg calls (key hidden by default), so the
    # full form comes from include_key: true.
    full = JSON.build { |b| agent.to_json(b, include_key: true) }
    parsed = Halite::Agent.from_json(full)
    parsed.id.should eq "ag1"
    parsed.name.should eq "box"
    parsed.key.should eq "k" * 32
    parsed.status.should eq "active"
    parsed.tags.should eq "red"
    parsed.hostname.should eq "BOX-1"
    parsed.username.should eq "root"
    parsed.ip.should eq "10.0.0.2"
    parsed.os_info.not_nil!["os"].as_s.should eq "linux"
    parsed.first_seen.should eq "2026-01-01T00:00:00Z"
    parsed.last_seen.should eq "2026-01-02T00:00:00Z"
    parsed.sleep.should eq 30
    parsed.jitter.should eq 20
    parsed.listener_id.should be_nil
    parsed.pending_tasks.should eq 0
  end

  it "keeps the wire format: key only with include_key" do
    agent = build_agent
    without = JSON.build { |b| agent.to_json(b) }
    parsed_without = JSON.parse(without)
    parsed_without["key"]?.should be_nil
    parsed_without["hostname"].raw.should eq "BOX-1"

    with_key = JSON.build { |b| agent.to_json(b, include_key: true) }
    JSON.parse(with_key)["key"].as_s.should eq "k" * 32
  end

  it "round-trips through YAML (os_info is JSON-only)" do
    agent = build_agent(listener_id: "lis1", pending_tasks: 3)
    parsed = Halite::Agent.from_yaml(agent.to_yaml)
    parsed.id.should eq "ag1"
    parsed.name.should eq "box"
    parsed.key.should eq "k" * 32
    parsed.status.should eq "active"
    parsed.hostname.should eq "BOX-1"
    parsed.ip.should eq "10.0.0.2"
    parsed.os_info.should be_nil # JSON::Any has no YAML form
    parsed.first_seen.should eq "2026-01-01T00:00:00Z"
    parsed.listener_id.should eq "lis1"
    parsed.pending_tasks.should eq 3
  end

  it "tolerates null columns from the JSON form" do
    bare = Halite::Agent.new(
      id: "ag2", name: "fresh", key: "k2", status: "active", tags: "",
      notes: "", hostname: nil, username: nil, ip: nil, os_info: nil,
      first_seen: nil, last_seen: nil, sleep: 30, jitter: 20,
    )
    full = JSON.build { |b| bare.to_json(b, include_key: true) }
    parsed = Halite::Agent.from_json(full)
    parsed.hostname.should be_nil
    parsed.os_info.should be_nil
    parsed.first_seen.should be_nil
    parsed.listener_id.should be_nil
  end
end

describe "Halite.parse_kill_date" do
  it "converts a valid ISO date to UTC-midnight epoch seconds" do
    Halite.parse_kill_date("2030-06-15").should eq Time.utc(2030, 6, 15).to_unix
    # Surrounding whitespace is tolerated (stripped before validation).
    Halite.parse_kill_date("  2030-06-15  ").should eq Time.utc(2030, 6, 15).to_unix
    # Leap year inside the range; 2100 is NOT a leap year (div-100 rule).
    Halite.parse_kill_date("2000-02-29").should eq Time.utc(2000, 2, 29).to_unix
    Halite.parse_kill_date("2100-02-28").should eq Time.utc(2100, 2, 28).to_unix
  end

  it "treats blank input as no kill date" do
    Halite.parse_kill_date(nil).should be_nil
    Halite.parse_kill_date("").should be_nil
    Halite.parse_kill_date("   ").should be_nil
  end

  it "rejects malformed dates, out-of-range years and impossible calendar dates" do
    ["2030-6-5", "not-a-date", "2030/06/15", "1999-12-31", "2101-01-01",
     "2030-13-01", "2030-00-15", "2030-01-00", "2030-02-30"].each do |raw|
      expect_raises(ArgumentError, /kill_date/) { Halite.parse_kill_date(raw) }
    end
  end
end