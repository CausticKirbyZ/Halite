require "./spec_helper"

# Settings class unit coverage (own Store, independent of the boot server)
# plus HTTP coverage of the login flow and the users-section management
# API against the booted spec server.
describe Halite::Settings do
  it "bootstraps an empty users section, authenticates, and manages users" do
    store = Halite::Store.new(File.tempname("halite_settings_unit"))
    begin
      settings = Halite::Settings.new(store.db)
      settings.users.should be_empty

      # Empty password -> generated one, returned for the startup log.
      user, created, password = settings.ensure_bootstrap("admin", "", "tok-1")
      created.should be_true
      password.should_not be_empty
      user.username.should eq "admin"
      user.api_key.should eq "tok-1"

      settings.authenticate("admin", password).should_not be_nil
      settings.authenticate("admin", "wrong-password").should be_nil
      settings.authenticate("ghost", password).should be_nil

      settings.api_key_valid?("tok-1").should be_true
      settings.api_key_valid?("nope").should be_false
      settings.api_key_valid?(nil).should be_false

      # A second bootstrap is a no-op and returns the existing account.
      existing, created2, _ = settings.ensure_bootstrap("other", "pw", "tok-2")
      created2.should be_false
      existing.username.should eq "admin"
      settings.users.size.should eq 1

      # add_user generates an API key; duplicates are rejected.
      op = settings.add_user("operator", "op-pass")
      op.api_key.should_not be_empty
      expect_raises(ArgumentError) { settings.add_user("operator", "op-pass") }
      expect_raises(ArgumentError) { settings.add_user("", "pw") }

      # Persistence round-trip: a fresh Settings over the same DB sees the
      # section (hash included) and can authenticate again.
      reread = Halite::Settings.new(store.db)
      reread.users.map(&.username).sort.should eq ["admin", "operator"]
      reread.authenticate("operator", "op-pass").should_not be_nil
      reread.authenticate("admin", password).should_not be_nil
      reread.api_key_valid?(op.api_key).should be_true

      # Removal.
      reread.remove_user("operator").should be_true
      reread.remove_user("ghost").should be_false
      reread.find_user("operator").should be_nil
      reread.api_key_valid?(op.api_key).should be_false
      reread.authenticate("operator", "op-pass").should be_nil
    ensure
      store.close
    end
  end

  it "upserts users idempotently (config-file seeding)" do
    store = Halite::Store.new(File.tempname("halite_settings_upsert"))
    begin
      settings = Halite::Settings.new(store.db)

      # New username -> created like add_user (key generated or taken).
      user = settings.upsert_user("seeded", "pw-1", "seeded-key")
      user.username.should eq "seeded"
      settings.authenticate("seeded", "pw-1").should_not be_nil
      settings.find_user("seeded").not_nil!.api_key.should eq "seeded-key"

      # Existing username -> password re-applied, API key kept when the
      # upsert doesn't carry one; a carried key replaces it.
      settings.upsert_user("seeded", "pw-2")
      settings.authenticate("seeded", "pw-2").should_not be_nil
      settings.authenticate("seeded", "pw-1").should be_nil
      settings.find_user("seeded").not_nil!.api_key.should eq "seeded-key"
      settings.upsert_user("seeded", "pw-3", "rotated-key")
      settings.find_user("seeded").not_nil!.api_key.should eq "rotated-key"
      settings.api_key_valid?("seeded-key").should be_false
      settings.api_key_valid?("rotated-key").should be_true
      settings.users.size.should eq 1 # no duplicates

      # Same validation as add_user.
      expect_raises(ArgumentError) { settings.upsert_user("", "pw") }
      expect_raises(ArgumentError) { settings.upsert_user("x", "") }
    ensure
      store.close
    end
  end
end

describe "settings login and users API" do
  base_url = "http://127.0.0.1:#{Halite::TEST_PORT}"
  client = api_client

  it "exchanges username/password for the API key at /api/v1/auth/login" do
    # No auth header: the login endpoint is public by design.
    response = client.post(
      "/api/v1/auth/login",
      HTTP::Headers{"Content-Type" => "application/json"},
      body: {username: Halite::TEST_ADMIN_USER, password: Halite::TEST_ADMIN_PASSWORD}.to_json,
    )
    response.status_code.should eq 200
    parsed = JSON.parse(response.body)
    parsed["username"].as_s.should eq Halite::TEST_ADMIN_USER
    # The bootstrap reuses the legacy API token as the admin's key, so
    # pre-login credentials keep working everywhere.
    parsed["api_key"].as_s.should eq Halite::TEST_TOKEN
  end

  it "rejects a wrong password with 401" do
    response = client.post(
      "/api/v1/auth/login",
      HTTP::Headers{"Content-Type" => "application/json"},
      body: {username: Halite::TEST_ADMIN_USER, password: "definitely-wrong"}.to_json,
    )
    response.status_code.should eq 401
    JSON.parse(response.body)["error"].as_s.should eq "invalid username or password"
  end

  it "rejects an incomplete login body with 400" do
    response = client.post(
      "/api/v1/auth/login",
      HTTP::Headers{"Content-Type" => "application/json"},
      body: {username: Halite::TEST_ADMIN_USER}.to_json,
    )
    response.status_code.should eq 400
  end

  it "manages the users section and issues working API keys" do
    headers = HTTP::Headers{
      "Authorization" => "Bearer #{Halite::TEST_TOKEN}",
      "Content-Type"  => "application/json",
    }

    # Create a second operator; the response is the only place its key shows.
    created = client.post(
      "/api/v1/settings/users", headers.dup,
      body: {username: "spec-operator", password: "op-pass"}.to_json,
    )
    created.status_code.should eq 201
    parsed = JSON.parse(created.body)
    parsed["username"].as_s.should eq "spec-operator"
    op_key = parsed["api_key"].as_s
    op_key.should_not be_empty

    # Duplicate username is a conflict.
    dup = client.post(
      "/api/v1/settings/users", headers.dup,
      body: {username: "spec-operator", password: "other-pass"}.to_json,
    )
    dup.status_code.should eq 409

    # The new account can log in and gets the same key back.
    login = client.post(
      "/api/v1/auth/login",
      HTTP::Headers{"Content-Type" => "application/json"},
      body: {username: "spec-operator", password: "op-pass"}.to_json,
    )
    login.status_code.should eq 200
    JSON.parse(login.body)["api_key"].as_s.should eq op_key

    # ...and its API key authorizes normal API calls.
    ok = client.get("/api/v1/agents", HTTP::Headers{"Authorization" => "Bearer #{op_key}"})
    ok.status_code.should eq 200

    # The users listing is key-free (one-time-exposure contract): a
    # username + timestamp summary only — never API keys, never password
    # hashes. The create response above is the only place the key shows.
    listing = client.get("/api/v1/settings/users", headers.dup)
    listing.status_code.should eq 200
    users = JSON.parse(listing.body)["users"].as_a
    usernames = users.map(&.["username"].as_s)
    usernames.should contain "spec-operator"
    usernames.should contain Halite::TEST_ADMIN_USER
    users.each do |u|
      u.as_h.has_key?("api_key").should be_false
      u.to_json.should_not contain("password_hash")
    end

    # Deleting the user kills its key.
    deleted = client.delete("/api/v1/settings/users/spec-operator", headers.dup)
    deleted.status_code.should eq 200
    after = client.get("/api/v1/agents", HTTP::Headers{"Authorization" => "Bearer #{op_key}"})
    after.status_code.should eq 401
    client.delete("/api/v1/settings/users/ghost", headers.dup).status_code.should eq 404
  end
end