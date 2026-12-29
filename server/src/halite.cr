require "./server"

module Halite
  def self.run(args = ARGV)
    config =
      begin
        Config.from_cli(args)
      rescue ex : Config::InfoExit
        puts ex.text
        exit 0
      rescue ex : OptionParser::Exception
        STDERR.puts "Halite: #{ex.message}"
        STDERR.puts "run 'Halite --help' for usage"
        exit 2
      rescue ex : ArgumentError
        STDERR.puts "Halite: #{ex.message}"
        exit 2
      end

    setup(config)
    Log.info { "Halite #{VERSION} listening on #{config.bind}:#{config.port}" }
    Log.info { "database: #{config.db_path}" }
    Log.info { "config file: #{config.config_path}" } if config.config_path
    # (The operator API token is logged by setup, and only when it was
    # newly seeded — see Halite.setup.)
    Kemal.run
  end
end

Halite.run