require "./server"

module NewC2
  def self.run(args = ARGV)
    config =
      begin
        Config.from_cli(args)
      rescue ex : Config::InfoExit
        puts ex.text
        exit 0
      rescue ex : OptionParser::Exception
        STDERR.puts "new_c2: #{ex.message}"
        STDERR.puts "run 'new_c2 --help' for usage"
        exit 2
      rescue ex : ArgumentError
        STDERR.puts "new_c2: #{ex.message}"
        exit 2
      end

    setup(config)
    Log.info { "new_c2 #{VERSION} listening on #{config.bind}:#{config.port}" }
    Log.info { "database: #{config.db_path}" }
    Log.info { "config file: #{config.config_path}" } if config.config_path
    Log.info { "operator login: #{config.admin_user} (API token: #{config.api_token})" }
    Kemal.run
  end
end

NewC2.run