require "socket"

# getifaddrs FFI for the machine-local address group (see
# Halite::BindAddresses below). Declared only where the symbol exists —
# Linux/macOS/BSD have it; every other platform compiles the empty-list
# path instead (the endpoint still serves the stable + configured groups,
# so startup never depends on the interface stack).
#
# Only the four fields the walk reads are declared (next / name / flags /
# addr): the trailing platform-specific fields (netmask, the dstaddr/data
# union) sit PAST ifa_addr on every supported layout, so the partial shape
# is layout-compatible with the real struct on all of them.
{% if flag?(:linux) || flag?(:darwin) || flag?(:bsd) %}
  lib LibC
    struct IfAddrs
      ifa_next : IfAddrs*
      ifa_name : Char*
      ifa_flags : UInt32
      ifa_addr : ::LibC::Sockaddr*
    end

    fun getifaddrs(ifap : IfAddrs**) : Int32
    fun freeifaddrs(ifap : IfAddrs*) : Void
  end
{% end %}

module Halite
  # The server-provided bind-address list (docs/protocol.md "Bind
  # addresses"): the SERVER owns the bindable address space — it binds the
  # main port and every listener socket and receives the agents' check-ins
  # — so the operator client asks HERE which addresses it can offer when
  # creating a listener or payload, instead of guessing from the
  # operator's own machine.
  #
  # The served list is assembled in a fixed order (stable wildcard /
  # loopback candidates, then the machine's local IP literals, then the
  # addresses the server configuration already names), normalized (plain
  # IP literals become scope-free canonical forms; hostnames ride through
  # exactly as configured) and deduplicated (first occurrence wins).
  # Only address strings are exposed — no interface names, masks or other
  # metadata.
  #
  # This file is the pure address logic; the API operation that feeds it
  # the configured group (main bind, listener hosts, hosting bind) is
  # Halite.list_bind_addresses in api.cr.
  module BindAddresses
    # The first group, always served in this exact order: the wildcard and
    # loopback candidates that work on every machine. The IPv6
    # equivalents ride alongside the IPv4 pair (dual-stack binds are the
    # common case); a machine without IPv6 simply never picks them.
    STABLE_CANDIDATES = ["0.0.0.0", "127.0.0.1", "::", "::1"]

    # The machine's current local IP address literals — every interface
    # getifaddrs reports, link-local included (they are bindable) — in
    # enumeration order; #assemble applies the deterministic ordering.
    # Only INET/INET6 entries carry addresses (the walk also sees
    # AF_PACKET and friends on Linux); anything else is skipped. Empty on
    # platforms without getifaddrs and when the lookup fails: a broken
    # interface stack must not break the endpoint or startup.
    def self.local_ip_literals : Array(String)
      {% if flag?(:linux) || flag?(:darwin) || flag?(:bsd) %}
        list_ptr = Pointer(LibC::IfAddrs).null
        return [] of String unless LibC.getifaddrs(pointerof(list_ptr)) == 0
        literals = [] of String
        begin
          entry = list_ptr
          while entry
            if (addr = entry.value.ifa_addr)
              family = addr.value.sa_family
              if family == Socket::Family::INET.value || family == Socket::Family::INET6.value
                # #address is the bare literal — the zone id (interface
                # metadata) only rides #to_s, so there is nothing else to
                # strip here.
                literals << Socket::IPAddress.from(addr).address
              end
            end
            entry = entry.value.ifa_next
          end
        ensure
          LibC.freeifaddrs(list_ptr)
        end
        literals
      {% else %}
        [] of String
      {% end %}
    end

    # Normalizes one value for the list, or nil when it carries nothing
    # (empty/whitespace):
    # * the RFC 4007 scope suffix ("%zone") is stripped from IP literals —
    #   the zone is interface metadata the list must not carry, the bare
    #   literal is the bind candidate;
    # * plain IP literals are canonicalized (lowercase hex, RFC 5952 "::"
    #   compression, mixed notation for v4-mapped addresses) so equivalent
    #   spellings deduplicate;
    # * everything else rides through EXACTLY as configured (hostnames).
    def self.normalize(value : String) : String?
      text = value.strip
      return nil if text.empty?
      if (idx = text.index('%'))
        head = text[0, idx]
        text = head if ip_literal?(head)
      end
      return text unless ip_literal?(text)
      # The validity checks above ran the same parse IPAddress.new uses,
      # so the rescue is belt-and-suspenders: a configured value must
      # never 500 the endpoint.
      begin
        Socket::IPAddress.new(text, 0).address
      rescue Socket::Error
        text
      end
    end

    # Assembles the served list: the stable candidates first, then the
    # machine-local group (sorted — IPv4 before IPv6, each ascending by
    # numeric value — so the output never depends on getifaddrs' interface
    # walk order), then the configured group in the order given. Unique:
    # first occurrence wins, so a configured address that is already a
    # stable candidate or a local literal does not repeat.
    def self.assemble(local : Array(String), configured : Array(String)) : Array(String)
      result = [] of String
      seen = Set(String).new
      [
        STABLE_CANDIDATES,
        local.uniq.sort_by { |literal| ip_sort_key(literal) },
        configured,
      ].each do |group|
        group.each do |value|
          normalized = normalize(value)
          next unless normalized
          next unless seen.add?(normalized)
          result << normalized
        end
      end
      result
    end

    private def self.ip_literal?(text : String) : Bool
      Socket::IPAddress.valid_v4?(text) || Socket::IPAddress.valid_v6?(text)
    end

    # The deterministic sort key of the machine-local group: family rank
    # (IPv4 before IPv6) plus the address as a number. Literals that parse
    # as neither (defensive — enumeration only yields IP literals) tie at
    # the head of the IPv6 group.
    private def self.ip_sort_key(address : String) : Tuple(Int32, UInt128)
      if (v4 = Socket::IPAddress.parse_v4_fields?(address))
        value = 0_u128
        v4.each_with_index { |byte, i| value |= byte.to_u128 << ((3 - i) * 8) }
        {0, value}
      else
        value = 0_u128
        if (v6 = Socket::IPAddress.parse_v6_fields?(address))
          v6.each_with_index { |field, i| value |= field.to_u128 << ((7 - i) * 16) }
        end
        {1, value}
      end
    end
  end
end
