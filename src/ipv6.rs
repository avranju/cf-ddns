use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use netlink_sys::{
    AsyncSocket, AsyncSocketExt, Socket, SocketAddr, TokioSocket, protocols::NETLINK_ROUTE,
};
use tokio::signal;

/// RTNLGRP_LINK multicast group — kernel notifies on link up/down and carrier changes.
const RTNLGRP_LINK: u32 = 1;
/// RTNLGRP_IPV6_IFADDR multicast group — kernel notifies on IPv6 address changes.
const RTNLGRP_IPV6_IFADDR: u32 = 9;
/// RTNLGRP_IPV6_ROUTE multicast group — kernel notifies on IPv6 route changes.
const RTNLGRP_IPV6_ROUTE: u32 = 11;
/// RTNLGRP_IPV6_RULE multicast group — kernel notifies on IPv6 policy rule changes.
const RTNLGRP_IPV6_RULE: u32 = 19;
/// RTNLGRP_NEXTHOP multicast group — kernel notifies on nexthop object/group changes.
const RTNLGRP_NEXTHOP: u32 = 32;

/// Well-known public global IPv6 destination (Cloudflare DNS) used only for
/// local kernel FIB route lookups (`RTM_GETROUTE`); no packets are sent.
const PROBE_GLOBAL_IPV6: Ipv6Addr = Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);

// Linux interface flags from <linux/if.h>.
const IFF_UP: u32 = 1 << 0;
const IFF_LOWER_UP: u32 = 1 << 16;

// Linux IPv6 address flags from <linux/if_addr.h>.
const IFA_F_TEMPORARY: u32 = 0x01;
const IFA_F_DADFAILED: u32 = 0x08;
const IFA_F_DEPRECATED: u32 = 0x20;
const IFA_F_TENTATIVE: u32 = 0x40;
const IFA_F_PERMANENT: u32 = 0x80;
const IFA_F_UNUSABLE: u32 = IFA_F_TEMPORARY | IFA_F_DADFAILED | IFA_F_DEPRECATED | IFA_F_TENTATIVE;
const SCOPE_GLOBAL: u8 = 0x00;

// Linux rtnetlink protocol constants from <linux/netlink.h>, <linux/rtnetlink.h>,
// <linux/if_link.h>, <linux/if_addr.h>, and <linux/nexthop.h>.
const AF_INET6: u8 = 10;
const NLMSG_NOOP: u16 = 1;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
const RTM_NEWROUTE: u16 = 24;
const RTM_GETROUTE: u16 = 26;
const RTM_NEWNEXTHOP: u16 = 104;
const RTM_GETNEXTHOP: u16 = 106;
const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_DUMP_INTR: u16 = 0x0010;
const NLM_F_ROOT: u16 = 0x0100;
const NLM_F_MATCH: u16 = 0x0200;
const NLM_F_DUMP: u16 = NLM_F_ROOT | NLM_F_MATCH;
const NLA_TYPE_MASK: u16 = 0x3fff;
const IFLA_IFNAME: u16 = 3;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFA_CACHEINFO: u16 = 6;
const IFA_FLAGS: u16 = 8;
const RTA_DST: u16 = 1;
const RTA_SRC: u16 = 2;
const RTA_OIF: u16 = 4;
const RTA_PRIORITY: u16 = 6;
const RTA_MULTIPATH: u16 = 9;
const RTA_TABLE: u16 = 15;
const RTA_PREF: u16 = 20;
const RTA_NH_ID: u16 = 30;
const NHA_ID: u16 = 1;
const NHA_GROUP: u16 = 2;
const NHA_BLACKHOLE: u16 = 4;
const NHA_OIF: u16 = 5;
const RT_TABLE_MAIN: u32 = 254;
const RTN_UNICAST: u8 = 1;
const RTNH_F_DEAD: u32 = 0x01;
const RTNH_F_LINKDOWN: u32 = 0x10;
const RT_SCOPE_UNIVERSE: u8 = 0x00;
const RT_SCOPE_SITE: u8 = 0xc8;
const RT_SCOPE_LINK: u8 = 0xfd;
const RT_SCOPE_HOST: u8 = 0xfe;
const NLMSG_HDRLEN: usize = 16;
const IFINFOMSG_LEN: usize = 16;
const IFADDRMSG_LEN: usize = 8;
const RTMSG_LEN: usize = 12;
const NHMSG_LEN: usize = 8;
const RTA_HDRLEN: usize = 4;
const RTNH_HDRLEN: usize = 8;
const NEXTHOP_GRP_LEN: usize = 8;
const MAX_DUMP_RETRIES: usize = 3;

/// Returns true if `addr` is a globally routable public IPv6 unicast address.
///
/// Linux assigns `RT_SCOPE_UNIVERSE` (0x00) to non-public ranges such as
/// unique local addresses (`fc00::/7`, e.g. Tailscale) and documentation
/// prefixes (`2001:db8::/32`, commonly used on Docker bridges). Restricting
/// to `2000::/3` minus non-globally-reachable IANA special-purpose blocks
/// prevents publishing private or documentation addresses to public DNS.
fn is_public_global_ipv6(addr: Ipv6Addr) -> bool {
    let [s0, s1, s2, ..] = addr.segments();

    // Must fall inside the global unicast allocation 2000::/3.
    if (s0 & 0xe000) != 0x2000 {
        return false;
    }

    // 2001:db8::/32 — RFC 3849 documentation (often used by Docker bridges)
    if s0 == 0x2001 && s1 == 0x0db8 {
        return false;
    }
    // 3fff::/20 — RFC 9637 documentation
    if s0 == 0x3fff && (s1 & 0xf000) == 0x0000 {
        return false;
    }
    // 2001:2::/48 — RFC 5180 benchmarking
    if s0 == 0x2001 && s1 == 0x0002 && s2 == 0x0000 {
        return false;
    }
    // 2001:10::/28 (RFC 4843 ORCHID) and 2001:20::/28 (RFC 7343 ORCHIDv2)
    if s0 == 0x2001 && ((s1 & 0xfff0) == 0x0010 || (s1 & 0xfff0) == 0x0020) {
        return false;
    }

    true
}

/// Parses IPv6 addresses from /proc/net/if_inet6 content.
///
/// The format is: address device_index prefix_len scope flags interface_name
///
/// Returns the first address where:
/// - scope is 0x00 (global)
/// - the interface matches `interface_filter`, if supplied
/// - none of `IFA_F_TEMPORARY`, `IFA_F_DADFAILED`, `IFA_F_DEPRECATED`, or
///   `IFA_F_TENTATIVE` are set
///
/// The flags field is parsed as u32 even though the kernel currently
/// reports only the low 8 bits of the IFA_F_* values, so an address is
/// rejected based on its real flag bits rather than a truncated value.
pub fn parse_ipv6_from_proc_content(
    content: &str,
    interface_filter: Option<&str>,
) -> Result<Ipv6Addr> {
    for line in content.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 6 {
            continue;
        }

        let addr_hex = parts[0];
        let scope = u8::from_str_radix(parts[3], 16).unwrap_or(0xff);
        let Ok(flags) = u32::from_str_radix(parts[4], 16) else {
            continue;
        };
        let iface = parts[5];

        // Filter by interface if specified.
        if let Some(filter) = interface_filter
            && iface != filter
        {
            continue;
        }

        // Check for global scope
        if scope != SCOPE_GLOBAL {
            continue;
        }

        // Exclude temporary and unusable transitional addresses.
        if flags & IFA_F_UNUSABLE != 0 {
            continue;
        }

        // Parse the IPv6 address from compact hex format
        if addr_hex.len() != 32 {
            continue;
        }

        let mut segments = [0u16; 8];
        let mut valid = true;
        for (i, segment) in segments.iter_mut().enumerate() {
            let start = i * 4;
            match u16::from_str_radix(&addr_hex[start..start + 4], 16) {
                Ok(v) => *segment = v,
                Err(_) => {
                    valid = false;
                    break;
                }
            }
        }

        if !valid {
            continue;
        }

        let addr = Ipv6Addr::from(segments);
        if !is_public_global_ipv6(addr) {
            continue;
        }

        tracing::debug!("Found usable global IPv6 address {addr} on interface {iface}");
        return Ok(addr);
    }

    Err(no_usable_addr_error(interface_filter))
}

fn no_usable_addr_error(interface_filter: Option<&str>) -> anyhow::Error {
    anyhow::anyhow!(
        "No usable global IPv6 address found{}",
        interface_filter
            .map(|i| format!(" on interface {i}"))
            .unwrap_or_default()
    )
}

/// Lifetime and assignment-timestamp metadata from rtnetlink `IFA_CACHEINFO`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AddressCacheInfo {
    /// Remaining preferred lifetime in seconds (`u32::MAX` = forever, `0` = deprecated).
    preferred_lft: u32,
    /// Remaining valid lifetime in seconds (`u32::MAX` = forever).
    valid_lft: u32,
    /// Creation timestamp in centiseconds since boot (`ifa_cacheinfo.cstamp`).
    cstamp: u32,
    /// Last update timestamp in centiseconds since boot (`ifa_cacheinfo.tstamp`).
    tstamp: u32,
}

/// Result of a kernel FIB route lookup (`RTM_GETROUTE` from a candidate source
/// address to `PROBE_GLOBAL_IPV6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RouteLookup {
    oif: u32,
    linkdown: bool,
    metric: u32,
    ra_pref: u8,
}

/// Source-address reachability determined by a kernel FIB lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RouteReachability {
    /// No kernel lookup was performed (for example in unit tests without lookups).
    Unknown,
    /// Kernel rejected or found no usable unicast route for this source address
    /// (unreachable, prohibit, blackhole, dead, or no route).
    Unreachable,
    /// Kernel resolved a usable unicast route for this source address.
    Routable(RouteLookup),
}

/// An IPv6 address entry retrieved via rtnetlink `RTM_GETADDR`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Ipv6AddressInfo {
    addr: Ipv6Addr,
    ifindex: u32,
    prefix_len: u8,
    /// Netlink `ifa_scope` (`RT_SCOPE_UNIVERSE = 0x00` for global).
    scope: u8,
    /// Full 32-bit `IFA_FLAGS` (falls back to 8-bit `ifa_flags` when absent).
    flags: u32,
    interface: String,
    cacheinfo: Option<AddressCacheInfo>,
    reachability: RouteReachability,
}

impl Ipv6AddressInfo {
    /// Returns the address flags, marking addresses with zero preferred lifetime
    /// as deprecated even if `IFA_F_DEPRECATED` has not yet been set.
    fn effective_flags(&self) -> u32 {
        let mut flags = self.flags;
        if self.cacheinfo.is_some_and(|ci| ci.preferred_lft == 0) {
            flags |= IFA_F_DEPRECATED;
        }
        flags
    }

    fn is_usable_global(&self, interface_filter: Option<&str>) -> bool {
        if let Some(filter) = interface_filter
            && self.interface != filter
        {
            return false;
        }
        self.scope == SCOPE_GLOBAL
            && is_public_global_ipv6(self.addr)
            && (self.effective_flags() & IFA_F_UNUSABLE) == 0
    }

    /// Preference ranking key within an interface: higher is preferred.
    ///
    /// Prefers the longest remaining preferred lifetime (which favors freshly
    /// delegated/refreshed prefixes over stale un-deprecated ones, handles WAN
    /// failover/failback, and keeps permanent addresses ahead of finite ones),
    /// breaking ties by valid lifetime, creation timestamp (most recently
    /// assigned), and last update timestamp.
    fn preference_key(&self) -> (u32, u32, u32, u32) {
        match self.cacheinfo {
            Some(ci) => (ci.preferred_lft, ci.valid_lft, ci.cstamp, ci.tstamp),
            None if self.flags & IFA_F_PERMANENT != 0 => (u32::MAX, u32::MAX, 0, 0),
            None => (0, 0, 0, 0),
        }
    }
}

/// A nexthop object or group retrieved via `RTM_GETNEXTHOP`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct NexthopEntry {
    id: u32,
    flags: u32,
    blackhole: bool,
    oif: Option<u32>,
    group_member_ids: Vec<u32>,
}

/// Intermediate IPv6 default-route record parsed from `RTM_NEWROUTE` prior to
/// resolving any `RTA_NH_ID` references via `RTM_GETNEXTHOP`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedDefaultRoute {
    inline_hops: Vec<(u32, bool)>,
    nh_id: Option<u32>,
    route_linkdown: bool,
    metric: u32,
    ra_pref: u8,
    src_prefix: Option<(Ipv6Addr, u8)>,
}

/// One usable (non-dead) nexthop of an IPv6 default route (`::/0`) in the main
/// routing table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DefaultRouteHop {
    oif: u32,
    linkdown: bool,
    metric: u32,
    ra_pref: u8,
    /// Optional source prefix (`from <prefix>/<len>`) for SADR default routes.
    src_prefix: Option<(Ipv6Addr, u8)>,
}

fn ipv6_in_prefix(addr: Ipv6Addr, prefix: Ipv6Addr, prefix_len: u8) -> bool {
    if prefix_len == 0 {
        return true;
    }
    if prefix_len >= 128 {
        return addr == prefix;
    }
    let mask = !0u128 << (128 - u32::from(prefix_len));
    (u128::from(addr) & mask) == (u128::from(prefix) & mask)
}

/// Converts Linux `ICMPV6_ROUTER_PREF_*` (1=high, 0=medium, 3=low) into a
/// monotonically increasing preference rank.
fn ra_pref_rank(pref: u8) -> u8 {
    match pref {
        1 => 2,
        0 => 1,
        _ => 0,
    }
}

type RouteCost = (bool, u32, std::cmp::Reverse<u8>, std::cmp::Reverse<u8>);
type AddressSelectionRank = (
    bool,
    Option<std::cmp::Reverse<RouteCost>>,
    (u32, u32, u32, u32),
);

impl DefaultRouteHop {
    fn matches(&self, info: &Ipv6AddressInfo) -> bool {
        if self.oif != info.ifindex {
            return false;
        }
        match self.src_prefix {
            None => true,
            Some((prefix, prefix_len)) => ipv6_in_prefix(info.addr, prefix, prefix_len),
        }
    }

    /// Route cost where lower is better: live before linkdown, lower metric
    /// before higher metric, higher RA router preference, and more-specific
    /// source prefix (`from`) match on ties.
    fn route_cost(&self) -> RouteCost {
        let src_len = self.src_prefix.map_or(0, |(_, len)| len);
        (
            self.linkdown,
            self.metric,
            std::cmp::Reverse(ra_pref_rank(self.ra_pref)),
            std::cmp::Reverse(src_len),
        )
    }
}

/// Full selection rank for a usable public global candidate (higher is better):
///
/// 1. `routable`: candidates the kernel can route (`Routable` / `Unknown`) beat
///    candidates rejected by the kernel (`Unreachable`, e.g. source-specific
///    `unreachable`/`prohibit`/`blackhole` routes or policy-unrouted bridges).
/// 2. `route_rank`: among routable candidates, addresses routed out of their
///    own interface (via kernel lookup — covering policy routing tables, SADR,
///    and nexthop IDs — or via a matching main-table default route hop, which
///    also breaks `ignore_routes_with_linkdown=0` ties in favor of live links)
///    outrank addresses without a matching egress route.
/// 3. `preference_key`: longest remaining preferred lifetime, valid lifetime,
///    and most recent creation/update timestamp.
fn address_selection_rank(
    info: &Ipv6AddressInfo,
    default_hops: &[DefaultRouteHop],
) -> AddressSelectionRank {
    let routable = info.reachability != RouteReachability::Unreachable;
    let route_rank = if !routable {
        None
    } else {
        let lookup_cost = match info.reachability {
            RouteReachability::Routable(lk) if lk.oif == info.ifindex => Some((
                lk.linkdown,
                lk.metric,
                std::cmp::Reverse(ra_pref_rank(lk.ra_pref)),
                std::cmp::Reverse(0u8),
            )),
            _ => None,
        };
        let dump_cost = default_hops
            .iter()
            .filter(|hop| hop.matches(info))
            .map(DefaultRouteHop::route_cost)
            .min();
        match (lookup_cost, dump_cost) {
            (Some(a), Some(b)) => Some(std::cmp::Reverse(a.min(b))),
            (Some(a), None) | (None, Some(a)) => Some(std::cmp::Reverse(a)),
            (None, None) => None,
        }
    };
    (routable, route_rank, info.preference_key())
}

/// Netlink multicast groups to monitor.
///
/// Route and policy-rule notifications are always subscribed because source-
/// specific reject routes and policy rules can affect address reachability even
/// when `--interface` is set. When no interface filter is configured, link and
/// nexthop notifications are also subscribed to detect carrier-down and nexthop
/// object/group failover.
fn netlink_multicast_groups(interface_filter: Option<&str>) -> &'static [u32] {
    if interface_filter.is_some() {
        &[RTNLGRP_IPV6_IFADDR, RTNLGRP_IPV6_ROUTE, RTNLGRP_IPV6_RULE]
    } else {
        &[
            RTNLGRP_IPV6_IFADDR,
            RTNLGRP_IPV6_ROUTE,
            RTNLGRP_IPV6_RULE,
            RTNLGRP_LINK,
            RTNLGRP_NEXTHOP,
        ]
    }
}

/// Sorts IPv6 addresses so usable public global addresses appear first,
/// preferring routable addresses matched by the best usable IPv6 egress route
/// (covering policy routing, source-specific routes, reject routes, and
/// nexthop IDs) before ranking by remaining lifetime and assignment recency.
///
/// Uses a stable sort so exact ties preserve the kernel's netlink order.
fn sort_addresses_by_preference(addrs: &mut [Ipv6AddressInfo], default_hops: &[DefaultRouteHop]) {
    addrs.sort_by(|a, b| {
        let key_a = (
            a.is_usable_global(None),
            address_selection_rank(a, default_hops),
        );
        let key_b = (
            b.is_usable_global(None),
            address_selection_rank(b, default_hops),
        );
        key_b.cmp(&key_a)
    });
}

/// Selects the best usable public global IPv6 address from netlink entries.
///
/// Prefers routable addresses matched by the best usable IPv6 egress route
/// before ranking by longest remaining preferred lifetime, valid lifetime, and
/// most recent creation/update timestamp. Exact ties keep the first matching
/// entry (consistent with `sort_addresses_by_preference`).
fn select_from_addresses(
    addrs: &[Ipv6AddressInfo],
    interface_filter: Option<&str>,
    default_hops: &[DefaultRouteHop],
) -> Option<Ipv6Addr> {
    let mut best: Option<&Ipv6AddressInfo> = None;
    for info in addrs {
        if !info.is_usable_global(interface_filter) {
            continue;
        }
        let rank = address_selection_rank(info, default_hops);
        match best {
            None => best = Some(info),
            Some(current_best) => {
                let best_rank = address_selection_rank(current_best, default_hops);
                if rank > best_rank {
                    best = Some(info);
                }
            }
        }
    }

    if let Some(info) = best {
        tracing::debug!(
            "Found usable global IPv6 address {} on interface {} (preferred_lft={:?}, valid_lft={:?}, cstamp={:?}, tstamp={:?})",
            info.addr,
            info.interface,
            info.cacheinfo.map(|c| c.preferred_lft),
            info.cacheinfo.map(|c| c.valid_lft),
            info.cacheinfo.map(|c| c.cstamp),
            info.cacheinfo.map(|c| c.tstamp),
        );
    }

    best.map(|info| info.addr)
}

fn rt_scope_to_proc_scope(rt_scope: u8) -> u8 {
    match rt_scope {
        RT_SCOPE_UNIVERSE => 0x00,
        RT_SCOPE_HOST => 0x10,
        RT_SCOPE_LINK => 0x20,
        RT_SCOPE_SITE => 0x40,
        _ => 0x80,
    }
}

/// Formats netlink IPv6 address entries in standard `/proc/net/if_inet6` format.
///
/// When called on entries sorted by `sort_addresses_by_preference`, the first
/// usable global entry for each interface in the output is guaranteed to match
/// `select_from_addresses`, allowing containerized `ddns` readers (which only
/// read the bind-mounted file) to pick the same preferred address.
fn format_if_inet6(addrs: &[Ipv6AddressInfo]) -> String {
    let mut out = String::new();
    for info in addrs {
        let flags = (info.effective_flags() & 0xff) as u8;
        let _ = writeln!(
            out,
            "{:032x} {:02x} {:02x} {:02x} {:02x} {:>8}",
            u128::from(info.addr),
            info.ifindex,
            info.prefix_len,
            rt_scope_to_proc_scope(info.scope),
            flags,
            info.interface,
        );
    }
    out
}

fn nlmsg_align(len: usize) -> usize {
    (len + 3) & !3
}

fn build_getlink_request(seq: u32) -> [u8; NLMSG_HDRLEN + IFINFOMSG_LEN] {
    let mut buf = [0u8; NLMSG_HDRLEN + IFINFOMSG_LEN];
    let len = buf.len() as u32;
    buf[0..4].copy_from_slice(&len.to_ne_bytes());
    buf[4..6].copy_from_slice(&RTM_GETLINK.to_ne_bytes());
    buf[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    buf[8..12].copy_from_slice(&seq.to_ne_bytes());
    buf
}

fn build_getaddr_request(seq: u32) -> [u8; NLMSG_HDRLEN + IFADDRMSG_LEN] {
    let mut buf = [0u8; NLMSG_HDRLEN + IFADDRMSG_LEN];
    let len = buf.len() as u32;
    buf[0..4].copy_from_slice(&len.to_ne_bytes());
    buf[4..6].copy_from_slice(&RTM_GETADDR.to_ne_bytes());
    buf[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    buf[8..12].copy_from_slice(&seq.to_ne_bytes());
    buf[NLMSG_HDRLEN] = AF_INET6;
    buf
}

fn build_getroute_request(seq: u32) -> [u8; NLMSG_HDRLEN + RTMSG_LEN] {
    let mut buf = [0u8; NLMSG_HDRLEN + RTMSG_LEN];
    let len = buf.len() as u32;
    buf[0..4].copy_from_slice(&len.to_ne_bytes());
    buf[4..6].copy_from_slice(&RTM_GETROUTE.to_ne_bytes());
    buf[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    buf[8..12].copy_from_slice(&seq.to_ne_bytes());
    buf[NLMSG_HDRLEN] = AF_INET6;
    buf
}

fn build_getnexthop_request(seq: u32) -> [u8; NLMSG_HDRLEN + NHMSG_LEN] {
    let mut buf = [0u8; NLMSG_HDRLEN + NHMSG_LEN];
    let len = buf.len() as u32;
    buf[0..4].copy_from_slice(&len.to_ne_bytes());
    buf[4..6].copy_from_slice(&RTM_GETNEXTHOP.to_ne_bytes());
    buf[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    buf[8..12].copy_from_slice(&seq.to_ne_bytes());
    // nh_family = AF_UNSPEC (0) so nexthop groups (which carry AF_UNSPEC) are
    // returned alongside IPv6 nexthops.
    buf
}

/// Builds a single (non-dump) `RTM_GETROUTE` lookup asking the kernel how it
/// routes traffic from `src` to `dst` across all policy rules, custom tables,
/// source-specific routes, reject routes, and nexthop objects.
fn build_route_lookup_request(seq: u32, dst: Ipv6Addr, src: Ipv6Addr) -> [u8; 68] {
    let mut buf = [0u8; 68];
    let len = buf.len() as u32;
    buf[0..4].copy_from_slice(&len.to_ne_bytes());
    buf[4..6].copy_from_slice(&RTM_GETROUTE.to_ne_bytes());
    buf[6..8].copy_from_slice(&NLM_F_REQUEST.to_ne_bytes());
    buf[8..12].copy_from_slice(&seq.to_ne_bytes());
    // rtmsg (12 bytes at offset 16): family=AF_INET6, dst_len=128, src_len=128, table=0
    buf[NLMSG_HDRLEN] = AF_INET6;
    buf[NLMSG_HDRLEN + 1] = 128;
    buf[NLMSG_HDRLEN + 2] = 128;
    // RTA_DST (20 bytes at offset 28)
    let dst_off = NLMSG_HDRLEN + RTMSG_LEN;
    buf[dst_off..dst_off + 2].copy_from_slice(&20u16.to_ne_bytes());
    buf[dst_off + 2..dst_off + 4].copy_from_slice(&RTA_DST.to_ne_bytes());
    buf[dst_off + 4..dst_off + 20].copy_from_slice(&dst.octets());
    // RTA_SRC (20 bytes at offset 48)
    let src_off = dst_off + 20;
    buf[src_off..src_off + 2].copy_from_slice(&20u16.to_ne_bytes());
    buf[src_off + 2..src_off + 4].copy_from_slice(&RTA_SRC.to_ne_bytes());
    buf[src_off + 4..src_off + 20].copy_from_slice(&src.octets());
    buf
}

fn is_unroutable_errno(errno: i32) -> bool {
    // Linux errno values returned by inet6_rtm_getroute when no usable route
    // exists or a reject/unreachable/prohibit/blackhole route matches:
    // ENOENT(2), ESRCH(3), EACCES(13, prohibit), EINVAL(22, blackhole),
    // EADDRNOTAVAIL(99), ENETDOWN(100), ENETUNREACH(101), EHOSTUNREACH(113).
    matches!(errno, 2 | 3 | 13 | 22 | 99 | 100 | 101 | 113)
}

/// Parses one datagram returned for a single `RTM_GETROUTE` lookup matching
/// `expected_seq`. Returns `Ok(None)` if no message in `buf` matched `expected_seq`.
fn parse_route_lookup_response(
    buf: &[u8],
    expected_seq: u32,
    link_carrier_up: &HashMap<u32, bool>,
) -> Result<Option<RouteReachability>> {
    let mut off = 0usize;
    while off + NLMSG_HDRLEN <= buf.len() {
        let nlmsg_len = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
        let nlmsg_type = u16::from_ne_bytes(buf[off + 4..off + 6].try_into().unwrap());
        let nlmsg_seq = u32::from_ne_bytes(buf[off + 8..off + 12].try_into().unwrap());

        if nlmsg_len < NLMSG_HDRLEN || off + nlmsg_len > buf.len() {
            anyhow::bail!(
                "Malformed netlink lookup response header (len={nlmsg_len}, remaining={})",
                buf.len() - off
            );
        }

        let payload = &buf[off + NLMSG_HDRLEN..off + nlmsg_len];
        off += nlmsg_align(nlmsg_len);

        if nlmsg_seq != expected_seq {
            continue;
        }

        match nlmsg_type {
            NLMSG_NOOP => continue,
            NLMSG_ERROR => {
                if payload.len() < 4 {
                    anyhow::bail!("Truncated NLMSG_ERROR payload");
                }
                let errno = i32::from_ne_bytes(payload[0..4].try_into().unwrap());
                if errno == 0 {
                    continue;
                }
                let code = -errno;
                if is_unroutable_errno(code) {
                    return Ok(Some(RouteReachability::Unreachable));
                }
                let os_err = io::Error::from_raw_os_error(code);
                anyhow::bail!("Netlink route lookup error: {os_err}");
            }
            RTM_NEWROUTE => {
                if payload.len() < RTMSG_LEN {
                    return Ok(Some(RouteReachability::Unreachable));
                }
                let family = payload[0];
                let rtm_type = payload[7];
                let rtm_flags = u32::from_ne_bytes(payload[8..12].try_into().unwrap());
                if family != AF_INET6 || rtm_type != RTN_UNICAST || (rtm_flags & RTNH_F_DEAD) != 0 {
                    return Ok(Some(RouteReachability::Unreachable));
                }

                let mut oif: Option<u32> = None;
                let mut metric: u32 = 0;
                let mut ra_pref: u8 = 0;
                let mut aoff = RTMSG_LEN;
                while aoff + RTA_HDRLEN <= payload.len() {
                    let rta_len =
                        u16::from_ne_bytes(payload[aoff..aoff + 2].try_into().unwrap()) as usize;
                    let rta_type =
                        u16::from_ne_bytes(payload[aoff + 2..aoff + 4].try_into().unwrap())
                            & NLA_TYPE_MASK;
                    if rta_len < RTA_HDRLEN || aoff + rta_len > payload.len() {
                        break;
                    }
                    let attr = &payload[aoff + RTA_HDRLEN..aoff + rta_len];
                    match rta_type {
                        RTA_OIF if attr.len() == 4 => {
                            oif = Some(u32::from_ne_bytes(attr.try_into().unwrap()));
                        }
                        RTA_PRIORITY if attr.len() == 4 => {
                            metric = u32::from_ne_bytes(attr.try_into().unwrap());
                        }
                        RTA_PREF if !attr.is_empty() => {
                            ra_pref = attr[0];
                        }
                        _ => {}
                    }
                    aoff += nlmsg_align(rta_len);
                }

                if let Some(idx) = oif
                    && idx != 0
                {
                    let carrier_up = link_carrier_up.get(&idx).copied().unwrap_or(true);
                    let linkdown = (rtm_flags & RTNH_F_LINKDOWN) != 0 || !carrier_up;
                    return Ok(Some(RouteReachability::Routable(RouteLookup {
                        oif: idx,
                        linkdown,
                        metric,
                        ra_pref,
                    })));
                }
                return Ok(Some(RouteReachability::Unreachable));
            }
            _ => continue,
        }
    }

    Ok(None)
}

fn netlink_lookup_ipv6_route(
    socket: &Socket,
    src: Ipv6Addr,
    link_carrier_up: &HashMap<u32, bool>,
    seq: &mut u32,
) -> Result<RouteReachability> {
    *seq = seq.wrapping_add(1);
    let current_seq = *seq;
    let req = build_route_lookup_request(current_seq, PROBE_GLOBAL_IPV6, src);
    socket
        .send(&req, 0)
        .context("Failed to send netlink route lookup request")?;

    loop {
        let (buf, _sender) = match socket.recv_from_full() {
            Ok(r) => r,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e).context("Failed to receive netlink route lookup response"),
        };

        if let Some(result) = parse_route_lookup_response(&buf, current_seq, link_carrier_up)? {
            return Ok(result);
        }
    }
}

/// Parses one datagram of netlink messages matching `expected_seq`.
///
/// Returns `(done, interrupted)`. Appends `(nlmsg_type, payload)` pairs for
/// data messages into `out`. Returns an error if `NLMSG_ERROR` or `NLMSG_DONE`
/// carries a negative status code.
fn parse_nlmsg_packet(
    buf: &[u8],
    expected_seq: u32,
    out: &mut Vec<(u16, Vec<u8>)>,
) -> Result<(bool, bool)> {
    let mut off = 0usize;
    let mut interrupted = false;

    while off + NLMSG_HDRLEN <= buf.len() {
        let nlmsg_len = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
        let nlmsg_type = u16::from_ne_bytes(buf[off + 4..off + 6].try_into().unwrap());
        let nlmsg_flags = u16::from_ne_bytes(buf[off + 6..off + 8].try_into().unwrap());
        let nlmsg_seq = u32::from_ne_bytes(buf[off + 8..off + 12].try_into().unwrap());

        if nlmsg_len < NLMSG_HDRLEN || off + nlmsg_len > buf.len() {
            anyhow::bail!(
                "Malformed netlink message header (len={nlmsg_len}, remaining={})",
                buf.len() - off
            );
        }

        let payload = &buf[off + NLMSG_HDRLEN..off + nlmsg_len];
        off += nlmsg_align(nlmsg_len);

        if nlmsg_seq != expected_seq {
            continue;
        }

        if nlmsg_flags & NLM_F_DUMP_INTR != 0 {
            interrupted = true;
        }

        match nlmsg_type {
            NLMSG_NOOP => continue,
            NLMSG_DONE => {
                if payload.len() >= 4 {
                    let status = i32::from_ne_bytes(payload[0..4].try_into().unwrap());
                    if status < 0 {
                        let os_err = io::Error::from_raw_os_error(-status);
                        anyhow::bail!("Netlink dump failed: {os_err}");
                    }
                } else if !payload.is_empty() {
                    anyhow::bail!("Truncated NLMSG_DONE payload (len={})", payload.len());
                }
                return Ok((true, interrupted));
            }
            NLMSG_ERROR => {
                if payload.len() < 4 {
                    anyhow::bail!("Truncated NLMSG_ERROR payload");
                }
                let errno = i32::from_ne_bytes(payload[0..4].try_into().unwrap());
                if errno == 0 {
                    continue;
                }
                let os_err = io::Error::from_raw_os_error(-errno);
                anyhow::bail!("Netlink error: {os_err}");
            }
            _ => out.push((nlmsg_type, payload.to_vec())),
        }
    }

    Ok((false, interrupted))
}

fn parse_rtm_newlink(payload: &[u8]) -> Option<(u32, String, bool)> {
    if payload.len() < IFINFOMSG_LEN {
        return None;
    }
    let ifi_index = i32::from_ne_bytes(payload[4..8].try_into().unwrap());
    let ifindex = u32::try_from(ifi_index).ok()?;
    let ifi_flags = u32::from_ne_bytes(payload[8..12].try_into().unwrap());
    let carrier_up = (ifi_flags & (IFF_UP | IFF_LOWER_UP)) == (IFF_UP | IFF_LOWER_UP);

    let mut off = IFINFOMSG_LEN;
    while off + RTA_HDRLEN <= payload.len() {
        let rta_len = u16::from_ne_bytes(payload[off..off + 2].try_into().unwrap()) as usize;
        let rta_type =
            u16::from_ne_bytes(payload[off + 2..off + 4].try_into().unwrap()) & NLA_TYPE_MASK;
        if rta_len < RTA_HDRLEN || off + rta_len > payload.len() {
            break;
        }
        let attr = &payload[off + RTA_HDRLEN..off + rta_len];
        if rta_type == IFLA_IFNAME {
            let trimmed = attr.split(|&b| b == 0).next().unwrap_or(attr);
            let name = std::str::from_utf8(trimmed).ok()?;
            return Some((ifindex, name.to_string(), carrier_up));
        }
        off += nlmsg_align(rta_len);
    }

    None
}

fn parse_rtm_newaddr(payload: &[u8], ifnames: &HashMap<u32, String>) -> Option<Ipv6AddressInfo> {
    if payload.len() < IFADDRMSG_LEN {
        return None;
    }
    let family = payload[0];
    if family != AF_INET6 {
        return None;
    }
    let prefix_len = payload[1];
    let mut flags = u32::from(payload[2]);
    let scope = payload[3];
    let ifindex = u32::from_ne_bytes(payload[4..8].try_into().unwrap());

    let mut ifa_address: Option<Ipv6Addr> = None;
    let mut ifa_local: Option<Ipv6Addr> = None;
    let mut cacheinfo: Option<AddressCacheInfo> = None;

    let mut off = IFADDRMSG_LEN;
    while off + RTA_HDRLEN <= payload.len() {
        let rta_len = u16::from_ne_bytes(payload[off..off + 2].try_into().unwrap()) as usize;
        let rta_type =
            u16::from_ne_bytes(payload[off + 2..off + 4].try_into().unwrap()) & NLA_TYPE_MASK;
        if rta_len < RTA_HDRLEN || off + rta_len > payload.len() {
            break;
        }
        let attr = &payload[off + RTA_HDRLEN..off + rta_len];
        match rta_type {
            IFA_ADDRESS if attr.len() == 16 => {
                let bytes: [u8; 16] = attr.try_into().unwrap();
                ifa_address = Some(Ipv6Addr::from(bytes));
            }
            IFA_LOCAL if attr.len() == 16 => {
                let bytes: [u8; 16] = attr.try_into().unwrap();
                ifa_local = Some(Ipv6Addr::from(bytes));
            }
            IFA_FLAGS if attr.len() == 4 => {
                flags = u32::from_ne_bytes(attr.try_into().unwrap());
            }
            IFA_CACHEINFO if attr.len() >= 16 => {
                cacheinfo = Some(AddressCacheInfo {
                    preferred_lft: u32::from_ne_bytes(attr[0..4].try_into().unwrap()),
                    valid_lft: u32::from_ne_bytes(attr[4..8].try_into().unwrap()),
                    cstamp: u32::from_ne_bytes(attr[8..12].try_into().unwrap()),
                    tstamp: u32::from_ne_bytes(attr[12..16].try_into().unwrap()),
                });
            }
            _ => {}
        }
        off += nlmsg_align(rta_len);
    }

    let addr = ifa_local.or(ifa_address)?;
    let interface = ifnames.get(&ifindex)?.clone();

    Some(Ipv6AddressInfo {
        addr,
        ifindex,
        prefix_len,
        scope,
        flags,
        interface,
        cacheinfo,
        reachability: RouteReachability::Unknown,
    })
}

fn parse_rtm_newroute(payload: &[u8]) -> Option<ParsedDefaultRoute> {
    if payload.len() < RTMSG_LEN {
        return None;
    }
    let family = payload[0];
    let dst_len = payload[1];
    let src_len = payload[2];
    let mut table = u32::from(payload[4]);
    let rtm_type = payload[7];
    let rtm_flags = u32::from_ne_bytes(payload[8..12].try_into().unwrap());

    if family != AF_INET6 || dst_len != 0 || src_len > 128 || rtm_type != RTN_UNICAST {
        return None;
    }

    // Exclude routes whose nexthop is marked dead by the kernel.
    if (rtm_flags & RTNH_F_DEAD) != 0 {
        return None;
    }
    let route_linkdown = (rtm_flags & RTNH_F_LINKDOWN) != 0;

    let mut src_addr: Option<Ipv6Addr> = None;
    let mut oif: Option<u32> = None;
    let mut nh_id: Option<u32> = None;
    let mut multipath_hops: Vec<(u32, bool)> = Vec::new();
    let mut metric: u32 = 0;
    let mut ra_pref: u8 = 0;

    let mut off = RTMSG_LEN;
    while off + RTA_HDRLEN <= payload.len() {
        let rta_len = u16::from_ne_bytes(payload[off..off + 2].try_into().unwrap()) as usize;
        let rta_type =
            u16::from_ne_bytes(payload[off + 2..off + 4].try_into().unwrap()) & NLA_TYPE_MASK;
        if rta_len < RTA_HDRLEN || off + rta_len > payload.len() {
            break;
        }
        let attr = &payload[off + RTA_HDRLEN..off + rta_len];
        match rta_type {
            RTA_SRC if attr.len() == 16 => {
                let bytes: [u8; 16] = attr.try_into().unwrap();
                src_addr = Some(Ipv6Addr::from(bytes));
            }
            RTA_TABLE if attr.len() == 4 => {
                table = u32::from_ne_bytes(attr.try_into().unwrap());
            }
            RTA_OIF if attr.len() == 4 => {
                oif = Some(u32::from_ne_bytes(attr.try_into().unwrap()));
            }
            RTA_NH_ID if attr.len() == 4 => {
                nh_id = Some(u32::from_ne_bytes(attr.try_into().unwrap()));
            }
            RTA_PRIORITY if attr.len() == 4 => {
                metric = u32::from_ne_bytes(attr.try_into().unwrap());
            }
            RTA_PREF if !attr.is_empty() => {
                ra_pref = attr[0];
            }
            RTA_MULTIPATH => {
                let mut nh_off = 0usize;
                while nh_off + RTNH_HDRLEN <= attr.len() {
                    let rtnh_len =
                        u16::from_ne_bytes(attr[nh_off..nh_off + 2].try_into().unwrap()) as usize;
                    if rtnh_len < RTNH_HDRLEN || nh_off + rtnh_len > attr.len() {
                        break;
                    }
                    let rtnh_flags = u32::from(attr[nh_off + 2]);
                    let rtnh_ifindex =
                        i32::from_ne_bytes(attr[nh_off + 4..nh_off + 8].try_into().unwrap());
                    if (rtnh_flags & RTNH_F_DEAD) == 0 && rtnh_ifindex > 0 {
                        let hop_linkdown = route_linkdown || (rtnh_flags & RTNH_F_LINKDOWN) != 0;
                        multipath_hops.push((rtnh_ifindex as u32, hop_linkdown));
                    }
                    nh_off += nlmsg_align(rtnh_len);
                }
            }
            _ => {}
        }
        off += nlmsg_align(rta_len);
    }

    if table != RT_TABLE_MAIN {
        return None;
    }

    let src_prefix = if src_len == 0 {
        None
    } else {
        Some((src_addr?, src_len))
    };

    let inline_hops = match oif {
        Some(idx) if idx != 0 => vec![(idx, route_linkdown)],
        _ => multipath_hops,
    };
    if inline_hops.is_empty() && nh_id.is_none() {
        return None;
    }

    Some(ParsedDefaultRoute {
        inline_hops,
        nh_id,
        route_linkdown,
        metric,
        ra_pref,
        src_prefix,
    })
}

fn parse_rtm_newnexthop(payload: &[u8]) -> Option<NexthopEntry> {
    if payload.len() < NHMSG_LEN {
        return None;
    }
    let flags = u32::from_ne_bytes(payload[4..8].try_into().unwrap());

    let mut id: Option<u32> = None;
    let mut blackhole = false;
    let mut oif: Option<u32> = None;
    let mut group_member_ids = Vec::new();

    let mut off = NHMSG_LEN;
    while off + RTA_HDRLEN <= payload.len() {
        let rta_len = u16::from_ne_bytes(payload[off..off + 2].try_into().unwrap()) as usize;
        let rta_type =
            u16::from_ne_bytes(payload[off + 2..off + 4].try_into().unwrap()) & NLA_TYPE_MASK;
        if rta_len < RTA_HDRLEN || off + rta_len > payload.len() {
            break;
        }
        let attr = &payload[off + RTA_HDRLEN..off + rta_len];
        match rta_type {
            NHA_ID if attr.len() == 4 => {
                id = Some(u32::from_ne_bytes(attr.try_into().unwrap()));
            }
            NHA_BLACKHOLE => {
                blackhole = true;
            }
            NHA_OIF if attr.len() == 4 => {
                oif = Some(u32::from_ne_bytes(attr.try_into().unwrap()));
            }
            NHA_GROUP => {
                let (chunks, _) = attr.as_chunks::<NEXTHOP_GRP_LEN>();
                for chunk in chunks {
                    let member_id = u32::from_ne_bytes(chunk[0..4].try_into().unwrap());
                    group_member_ids.push(member_id);
                }
            }
            _ => {}
        }
        off += nlmsg_align(rta_len);
    }

    Some(NexthopEntry {
        id: id?,
        flags,
        blackhole,
        oif,
        group_member_ids,
    })
}

fn resolve_nexthop_oifs(
    nh_id: u32,
    nexthops: &HashMap<u32, NexthopEntry>,
    inherited_linkdown: bool,
) -> Vec<(u32, bool)> {
    let Some(entry) = nexthops.get(&nh_id) else {
        return Vec::new();
    };
    if entry.blackhole || (entry.flags & RTNH_F_DEAD) != 0 {
        return Vec::new();
    }
    let linkdown = inherited_linkdown || (entry.flags & RTNH_F_LINKDOWN) != 0;

    if let Some(oif) = entry.oif
        && oif != 0
    {
        return vec![(oif, linkdown)];
    }

    let mut hops = Vec::new();
    for &member_id in &entry.group_member_ids {
        let Some(member) = nexthops.get(&member_id) else {
            continue;
        };
        if member.blackhole || (member.flags & RTNH_F_DEAD) != 0 {
            continue;
        }
        if let Some(oif) = member.oif
            && oif != 0
        {
            let member_linkdown = linkdown || (member.flags & RTNH_F_LINKDOWN) != 0;
            hops.push((oif, member_linkdown));
        }
    }
    hops
}

fn resolve_default_route_hops(
    routes: Vec<ParsedDefaultRoute>,
    nexthops: &HashMap<u32, NexthopEntry>,
) -> Vec<DefaultRouteHop> {
    let mut hops = Vec::new();
    for route in routes {
        let oif_hops = if !route.inline_hops.is_empty() {
            route.inline_hops
        } else if let Some(nh_id) = route.nh_id {
            resolve_nexthop_oifs(nh_id, nexthops, route.route_linkdown)
        } else {
            continue;
        };
        for (oif, linkdown) in oif_hops {
            hops.push(DefaultRouteHop {
                oif,
                linkdown,
                metric: route.metric,
                ra_pref: route.ra_pref,
                src_prefix: route.src_prefix,
            });
        }
    }
    hops
}

fn netlink_dump(
    socket: &Socket,
    mut build_req: impl FnMut(u32) -> Vec<u8>,
    seq: &mut u32,
) -> Result<Vec<(u16, Vec<u8>)>> {
    for _ in 0..MAX_DUMP_RETRIES {
        *seq = seq.wrapping_add(1);
        let current_seq = *seq;
        let req = build_req(current_seq);
        socket
            .send(&req, 0)
            .context("Failed to send netlink dump request")?;

        let mut messages = Vec::new();
        let mut interrupted = false;

        loop {
            let (buf, _sender) = match socket.recv_from_full() {
                Ok(r) => r,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e).context("Failed to receive netlink dump response"),
            };

            let (done, pkt_interrupted) = parse_nlmsg_packet(&buf, current_seq, &mut messages)?;
            interrupted |= pkt_interrupted;
            if done {
                break;
            }
        }

        if !interrupted {
            return Ok(messages);
        }
        tracing::debug!("Netlink dump interrupted (NLM_F_DUMP_INTR); retrying");
    }

    anyhow::bail!("Netlink dump interrupted after {MAX_DUMP_RETRIES} attempts")
}

/// Queries the kernel via rtnetlink (`RTM_GETLINK` + `RTM_GETADDR`, plus
/// `RTM_GETROUTE` and, when routes use `RTA_NH_ID` without inline hops,
/// `RTM_GETNEXTHOP`) for IPv6 addresses along with their lifetimes and
/// timestamps, sorted by preference.
///
/// When `interface_filter` is `Some`, only addresses on that interface are
/// retained so the published `if_inet6` snapshot cannot expose another
/// interface to a container whose config omits `interface`.
fn query_ipv6_addresses_netlink(
    interface_filter: Option<&str>,
) -> Result<(Vec<Ipv6AddressInfo>, Vec<DefaultRouteHop>)> {
    let mut socket = Socket::new(NETLINK_ROUTE).context("Failed to open NETLINK_ROUTE socket")?;
    socket
        .bind_auto()
        .context("Failed to bind NETLINK_ROUTE socket")?;
    socket
        .connect(&SocketAddr::new(0, 0))
        .context("Failed to connect NETLINK_ROUTE socket to kernel")?;

    let mut seq = 0u32;

    let link_msgs = netlink_dump(&socket, |s| build_getlink_request(s).to_vec(), &mut seq)?;
    let mut ifnames = HashMap::new();
    let mut link_carrier_up = HashMap::new();
    for (msg_type, payload) in link_msgs {
        if msg_type == RTM_NEWLINK
            && let Some((ifindex, name, carrier_up)) = parse_rtm_newlink(&payload)
        {
            ifnames.insert(ifindex, name);
            link_carrier_up.insert(ifindex, carrier_up);
        }
    }

    let addr_msgs = netlink_dump(&socket, |s| build_getaddr_request(s).to_vec(), &mut seq)?;
    let mut addrs = Vec::new();
    for (msg_type, payload) in addr_msgs {
        if msg_type == RTM_NEWADDR
            && let Some(info) = parse_rtm_newaddr(&payload, &ifnames)
        {
            if let Some(filter) = interface_filter
                && info.interface != filter
            {
                continue;
            }
            addrs.push(info);
        }
    }

    // Run a source-aware kernel FIB lookup for each usable public candidate.
    // This evaluates policy routing rules, custom routing tables, source-
    // specific reject/unreachable/prohibit/blackhole routes, SADR, and nexthop
    // objects directly through the kernel — even when --interface is set.
    for info in &mut addrs {
        if info.is_usable_global(interface_filter) {
            info.reachability =
                netlink_lookup_ipv6_route(&socket, info.addr, &link_carrier_up, &mut seq)?;
        }
    }

    let default_hops = if interface_filter.is_none() {
        let route_msgs = netlink_dump(&socket, |s| build_getroute_request(s).to_vec(), &mut seq)?;
        let parsed_routes: Vec<ParsedDefaultRoute> = route_msgs
            .into_iter()
            .filter_map(|(msg_type, payload)| {
                (msg_type == RTM_NEWROUTE)
                    .then(|| parse_rtm_newroute(&payload))
                    .flatten()
            })
            .collect();

        let needs_nexthop_lookup = parsed_routes
            .iter()
            .any(|r| r.inline_hops.is_empty() && r.nh_id.is_some());
        let mut nexthops = HashMap::new();
        if needs_nexthop_lookup {
            let nh_msgs =
                netlink_dump(&socket, |s| build_getnexthop_request(s).to_vec(), &mut seq)?;
            for (msg_type, payload) in nh_msgs {
                if msg_type == RTM_NEWNEXTHOP
                    && let Some(entry) = parse_rtm_newnexthop(&payload)
                {
                    nexthops.insert(entry.id, entry);
                }
            }
        }

        resolve_default_route_hops(parsed_routes, &nexthops)
    } else {
        Vec::new()
    };

    sort_addresses_by_preference(&mut addrs, &default_hops);
    Ok((addrs, default_hops))
}

fn filter_proc_content_by_interface(content: &str, interface_filter: Option<&str>) -> String {
    let Some(filter) = interface_filter else {
        return content.to_string();
    };
    let mut out = String::new();
    for line in content.lines() {
        if line.split_whitespace().nth(5) == Some(filter) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// Finds a usable global IPv6 address from local network interfaces.
///
/// When `if_inet6_path` is the default `/proc/net/if_inet6`, queries rtnetlink
/// directly so that the public-facing interface (or configured `interface_filter`)
/// is selected before ranking by remaining lifetime and assignment recency
/// (falling back to `/proc/net/if_inet6` if netlink is unavailable). When
/// `if_inet6_path` points to a custom file (such as the sorted snapshot
/// published by `cf-ddns ipv6` into a Docker container), reads from that file
/// directly.
pub fn find_local_ipv6(if_inet6_path: &str, interface_filter: Option<&str>) -> Result<Ipv6Addr> {
    if if_inet6_path == IF_INET6_PATH {
        match query_ipv6_addresses_netlink(interface_filter) {
            Ok((addrs, default_hops)) => {
                return select_from_addresses(&addrs, interface_filter, &default_hops)
                    .ok_or_else(|| no_usable_addr_error(interface_filter));
            }
            Err(e) => {
                tracing::warn!(
                    "Failed to query IPv6 addresses via netlink ({e}); falling back to {if_inet6_path}"
                );
            }
        }
    }

    let content = fs::read_to_string(if_inet6_path)
        .with_context(|| format!("Failed to read {if_inet6_path}"))?;
    parse_ipv6_from_proc_content(&content, interface_filter)
}

/// Path of the kernel's IPv6 address table on the host.
const IF_INET6_PATH: &str = "/proc/net/if_inet6";

/// Takes a single snapshot of the host's IPv6 addresses for both selection and
/// publication to `--output-path`.
///
/// Queries rtnetlink so addresses on the target interface (either
/// `interface_filter` or the public-facing default-route interface) are ranked
/// by remaining lifetime and assignment recency, and formats the snapshot in
/// `/proc/net/if_inet6` format with the preferred usable public address first.
/// Falls back to reading `/proc/net/if_inet6` directly if netlink fails.
fn read_ipv6_snapshot(interface_filter: Option<&str>) -> Result<(String, Option<Ipv6Addr>)> {
    match query_ipv6_addresses_netlink(interface_filter) {
        Ok((addrs, default_hops)) => {
            let selected = select_from_addresses(&addrs, interface_filter, &default_hops);
            let content = format_if_inet6(&addrs);
            Ok((content, selected))
        }
        Err(e) => {
            tracing::warn!(
                "Failed to query IPv6 addresses via netlink ({e}); falling back to {IF_INET6_PATH}"
            );
            let raw = read_proc_if_inet6()?;
            let content = filter_proc_content_by_interface(&raw, interface_filter);
            let selected = select_from_proc_content(&content, interface_filter);
            Ok((content, selected))
        }
    }
}

/// Selects the usable global IPv6 address from `if_inet6`-style content.
///
/// Returns `None` when no usable global address is present (for example, only
/// link-local addresses, or only temporary/tentative/deprecated/DAD-failed
/// addresses). Unlike `parse_ipv6_from_proc_content`, this never returns an
/// error: the absence of a usable address is a normal, transient state rather
/// than a fatal condition.
fn select_from_proc_content(content: &str, interface_filter: Option<&str>) -> Option<Ipv6Addr> {
    parse_ipv6_from_proc_content(content, interface_filter).ok()
}

/// What the monitor must do to the output file and the DDNS signal for a
/// notification. Driven by the delivery state only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StepAction {
    /// The output file and DDNS signal are already in sync with the selection:
    /// nothing to publish or signal.
    Ignore,
    /// The selection is usable but the output file and/or the DDNS signal do
    /// not yet reflect it: (re)write the file and signal as needed.
    Sync(Ipv6Addr),
    /// A usable address is no longer present in the delivery state: drop the
    /// delivery state so its reappearance is detected, but do not publish or
    /// signal.
    Lost,
}

/// How the selected usable global address changed, for observability. Driven
/// by the observed selection (what was actually selected), independent of the
/// delivery state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ObservedTransition {
    /// The selection is unchanged (this includes still-unavailable).
    Unchanged,
    /// A usable address became available.
    BecameAvailable(Ipv6Addr),
    /// The usable address changed from one value to another.
    Changed(Ipv6Addr, Ipv6Addr),
    /// A usable address became unavailable.
    BecameUnavailable(Ipv6Addr),
}

/// The full decision for one notification: what to do to the file/signal and
/// how the selected address changed. These are derived from separate state so
/// that a delivery failure does not mask a real selected-address transition in
/// the logs, and a logged transition is never based on a stale file snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Decision {
    /// The high-level action to take (see `StepAction`).
    action: StepAction,
    /// How the selected address changed (for observability).
    transition: ObservedTransition,
    /// The output file is stale relative to the selection and must be
    /// (re)written. Only meaningful when `current` is usable.
    write_file: bool,
    /// DDNS must be signalled about the selection. Only meaningful when the
    /// file ends up reflecting the selection. Signalling is required when a
    /// signal is pending (a retry) *or* the selection really changed — the
    /// latter because DDNS may have polled a stale intermediate snapshot during
    /// a failed-signal window, even if the last successful signal target
    /// happens to equal the current address.
    signal: bool,
}

/// Computes the write and signal requirements for one notification.
///
/// `write_file` is true when the selection is usable and the output file does
/// not yet reflect it. `signal` is true when the selection is usable and either
/// a signal is pending (a retry) or the selection really changed (see the
/// `Decision::signal` doc for why). This is the single source of truth for both
/// requirements so the action and the decision flags cannot diverge.
fn requirements(
    observed: Option<Ipv6Addr>,
    published: Option<Ipv6Addr>,
    signalled: Option<Ipv6Addr>,
    current: Option<Ipv6Addr>,
) -> (bool, bool) {
    let is_real_change = matches!(
        observed_transition(observed, current),
        ObservedTransition::BecameAvailable(_) | ObservedTransition::Changed(_, _)
    );
    (
        current.is_some() && published != current,
        current.is_some() && (signalled != current || is_real_change),
    )
}

/// Decides the high-level action for one notification from the full monitor
/// state.
///
/// `published` is the address in the output file and `signalled` is the address
/// DDNS has been told about. The action is derived from the concrete write and
/// signal requirements (plus the loss condition) so it can never contradict
/// them:
///
/// - `Sync` when the file must be (re)written or DDNS must be signalled. In
///   particular a real selected-address change yields `Sync` (to signal) even
///   when the delivery state already matches the selection, because DDNS may
///   have polled a stale intermediate snapshot during a failed-signal window.
/// - `Lost` when a usable address is gone from the delivery state: drop it so
///   its reappearance is detected, but do not publish or signal.
/// - `Ignore` only when nothing is required.
fn step(
    observed: Option<Ipv6Addr>,
    published: Option<Ipv6Addr>,
    signalled: Option<Ipv6Addr>,
    current: Option<Ipv6Addr>,
) -> StepAction {
    let (write_file, signal) = requirements(observed, published, signalled, current);
    if current.is_none() && (published.is_some() || signalled.is_some()) {
        // A usable address is gone from the delivery state: drop it so its
        // reappearance is detected, but do not publish or signal.
        StepAction::Lost
    } else if write_file || signal {
        // The selection is usable and the file and/or signal are out of sync.
        StepAction::Sync(current.unwrap())
    } else {
        // The selection is usable (or absent) and fully in sync: nothing to do.
        StepAction::Ignore
    }
}

/// Describes how the selected usable global address changed, from the observed
/// selection only.
fn observed_transition(
    observed: Option<Ipv6Addr>,
    current: Option<Ipv6Addr>,
) -> ObservedTransition {
    match (observed, current) {
        (None, None) => ObservedTransition::Unchanged,
        (Some(a), Some(b)) if a == b => ObservedTransition::Unchanged,
        (None, Some(a)) => ObservedTransition::BecameAvailable(a),
        (Some(a), Some(b)) => ObservedTransition::Changed(a, b),
        (Some(a), None) => ObservedTransition::BecameUnavailable(a),
    }
}

/// Computes the full decision for one notification from the observed selection
/// and the delivery state.
fn decide(
    observed: Option<Ipv6Addr>,
    published: Option<Ipv6Addr>,
    signalled: Option<Ipv6Addr>,
    current: Option<Ipv6Addr>,
) -> Decision {
    let transition = observed_transition(observed, current);
    // Single source of truth, shared with `step`, so the action and the flags
    // can never contradict each other.
    let (write_file, signal) = requirements(observed, published, signalled, current);
    Decision {
        action: step(observed, published, signalled, current),
        transition,
        write_file,
        signal,
    }
}

/// Monitors IPv6 address changes via netlink and writes the if_inet6 file only
/// when the usable global IPv6 address selected for the relevant interface
/// actually changes.
///
/// `RTNLGRP_IPV6_IFADDR` includes RTM_NEWADDR state updates such as a preferred
/// address becoming deprecated, in addition to address additions and removals.
///
/// The monitor keeps the last **selected** usable global address (`observed`,
/// advanced on every notification) separately from its **delivery** state
/// (`published`: what the output file holds, and `signalled`: what DDNS has
/// been told). A notification wakes DDNS only when the delivery state falls out
/// of sync with the selection, so benign notifications (unchanged
/// re-announcements, link-local events on other interfaces, lifetime refreshes,
/// ...) do not wake it, a failed publication is retried, and a reverted
/// selection is corrected instead of leaving a stale snapshot in the file. A
/// failed signal resets `signalled` to `None` so that even a forced signal to
/// the same address as the last successful one is remembered as pending and
/// retried on the next notification, rather than looking in-sync.
pub async fn run_ipv6_mode(
    output_path: PathBuf,
    signal_command: String,
    interface_filter: Option<String>,
) -> Result<()> {
    tracing::info!("Starting ipv6 mode, writing to {}", output_path.display());
    if let Some(iface) = &interface_filter {
        tracing::info!("Monitoring only interface {iface}");
    }

    // Establish the netlink subscription before taking the baseline so that any
    // address, route, or link change during initialization is queued for
    // processing rather than missed.
    let mut socket = TokioSocket::new(NETLINK_ROUTE)?;
    socket.socket_mut().bind_auto()?;
    for &group in netlink_multicast_groups(interface_filter.as_deref()) {
        if let Err(e) = socket.socket_mut().add_membership(group) {
            if group == RTNLGRP_NEXTHOP && e.kind() == io::ErrorKind::InvalidInput {
                tracing::debug!("Kernel does not support RTNLGRP_NEXTHOP multicast group: {e}");
            } else {
                return Err(e.into());
            }
        }
    }

    // Take a single baseline snapshot and publish it. We do not signal merely
    // because the monitor started: the ddns process reads the baseline on its
    // first tick, so the delivery state is modelled as already in sync with it.
    let (baseline, selected) = read_ipv6_snapshot(interface_filter.as_deref())?;
    write_if_inet6(&output_path, &baseline)?;
    // Track the last selected usable global address separately from the
    // delivery state (what the file holds and what DDNS has been told).
    let mut observed = selected;
    let mut published = selected;
    let mut signalled = selected;

    let mut sigterm = signal::unix::signal(signal::unix::SignalKind::terminate())?;
    let mut sigint = signal::unix::signal(signal::unix::SignalKind::interrupt())?;

    // Buffer large enough for typical netlink messages (including RTM_NEWLINK).
    let mut buf = vec![0u8; 16384];

    loop {
        tokio::select! {
            _ = sigterm.recv() => {
                tracing::info!("Received SIGTERM, exiting");
                break;
            }
            _ = sigint.recv() => {
                tracing::info!("Received SIGINT, exiting");
                break;
            }
            result = socket.recv(&mut buf) => {
                result.context("Netlink socket error")?;
                tracing::debug!("Received IPv6 netlink notification");

                // Use one snapshot for both address selection and publication.
                let (content, current) = match read_ipv6_snapshot(interface_filter.as_deref()) {
                    Ok(snapshot) => snapshot,
                    Err(e) => {
                        tracing::error!("Failed to read IPv6 address snapshot: {e}");
                        continue;
                    }
                };

                // Decide what to do to the file/signal from the delivery state
                // and how the selected address changed, independently, so a
                // delivery failure does not mask a real selected-address
                // transition in the logs.
                let Decision { action, transition, write_file, signal } =
                    decide(observed, published, signalled, current);

                // Advance the observed selection on every real selection
                // transition, regardless of whether delivery succeeds.
                observed = current;

                match action {
                    StepAction::Sync(addr) => {
                        // (Re)write the output file if it is stale, then signal
                        // DDNS if required and the file is correct. Each side
                        // effect is retried on a later notification if it
                        // fails, so a publication is never treated as handled
                        // before it has actually succeeded.
                        let mut did_write = false;
                        if write_file {
                            match write_if_inet6(&output_path, &content) {
                                Ok(()) => {
                                    published = Some(addr);
                                    did_write = true;
                                }
                                Err(e) => tracing::error!(
                                    "Failed to write if_inet6 file for {addr}: {e}; will retry on next notification"
                                ),
                            }
                        }
                        if signal && published == Some(addr) {
                            match signal_ddns(&signal_command).await {
                                Ok(()) => {
                                    signalled = Some(addr);
                                    // Choose the message from the transition (why the
                                    // signal was needed) and whether a publication
                                    // happened this round, so a real selected-address
                                    // change is not mistaken for a pending retry.
                                    let published = if did_write { "; published" } else { "" };
                                    match transition {
                                        ObservedTransition::Changed(old, new) => {
                                            tracing::info!(
                                                "Selected IPv6 address changed {old} -> {new}{published} and signalled ddns"
                                            );
                                        }
                                        ObservedTransition::BecameAvailable(new) => {
                                            tracing::info!(
                                                "IPv6 address {new} became available{published} and signalled ddns"
                                            );
                                        }
                                        _ if did_write => {
                                            tracing::info!("Published IPv6 address {addr} and signalled ddns");
                                        }
                                        _ => {
                                            // Unchanged and no write: only a previously
                                            // failed signal was pending, so no
                                            // publication occurred.
                                            tracing::info!(
                                                "Completed pending IPv6 update for {addr} and signalled ddns"
                                            );
                                        }
                                    }
                                }
                                Err(e) => {
                                    // A forced signal to the same address as the last
                                    // successful one would otherwise look in-sync
                                    // (`signalled == addr`) and never be retried. Reset
                                    // the delivery state so the failure is remembered as
                                    // pending and the next notification retries it.
                                    signalled = None;
                                    tracing::error!(
                                        "Signal command failed for {addr}: {e}; will retry on next notification"
                                    );
                                }
                            }
                        }
                    }
                    StepAction::Lost => {
                        // A usable address is gone: drop the delivery state so
                        // its reappearance is detected, but do not publish or
                        // signal; ddns keeps its last valid address (readable by
                        // the periodic fallback).
                        published = None;
                        signalled = None;
                    }
                    StepAction::Ignore => {}
                }

                // Report the selected-address transition independently of the
                // delivery action, so a selected address that becomes
                // unavailable is logged even when it was never published (for
                // example, after a failed write).
                match (transition, action) {
                    (ObservedTransition::BecameUnavailable(lost), _) => {
                        tracing::info!(
                            "Selected global IPv6 address {lost} became unavailable; not signalling ddns"
                        );
                    }
                    (ObservedTransition::Unchanged, StepAction::Ignore) => match current {
                        Some(addr) => {
                            tracing::debug!("Ignored notification: selected address {addr} unchanged");
                        }
                        None => {
                            tracing::debug!("Ignored notification: still no usable global IPv6 address");
                        }
                    },
                    // BecameAvailable/Changed (and any other combination) are
                    // reported by the delivery log above, or are a no-op.
                    _ => {}
                }
            }
        }
    }

    Ok(())
}

fn read_proc_if_inet6() -> Result<String> {
    fs::read_to_string(IF_INET6_PATH).with_context(|| format!("Failed to read {IF_INET6_PATH}"))
}

/// Publishes already-read `content` to the output path.
///
/// The caller passes the exact snapshot that was used to select the address, so
/// selection and publication always observe the same kernel state.
fn write_if_inet6(output_path: &Path, content: &str) -> Result<()> {
    if let Some(parent) = output_path.parent() {
        fs::create_dir_all(parent).context("Failed to create output directory")?;
    }
    fs::write(output_path, content)
        .with_context(|| format!("Failed to write to {}", output_path.display()))?;
    tracing::debug!("Wrote if_inet6 content to {}", output_path.display());
    Ok(())
}

async fn signal_ddns(signal_command: &str) -> Result<()> {
    tracing::info!("Running signal command: {signal_command}");
    let status = tokio::process::Command::new("sh")
        .arg("-c")
        .arg(signal_command)
        .status()
        .await
        .context("Failed to run signal command")?;
    if !status.success() {
        // Return an error so the caller treats the transition as not yet
        // delivered and retries on a later notification.
        anyhow::bail!(
            "Signal command exited with non-zero status: {status}; will retry on next notification"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_ipv6_from_proc_content_single_address() {
        let content = "fe80000000000000020c29fffe123456 02 40 20 80 eth0\n\
                       24067400000000000000000000000001 01 40 00 80 eth0";

        let result = parse_ipv6_from_proc_content(content, None);
        assert!(result.is_ok());
        let addr = result.unwrap();
        assert_eq!(addr.to_string(), "2406:7400::1");
    }

    #[test]
    fn test_parse_ipv6_from_proc_content_with_interface_filter() {
        let content = "24067400000000000000000000000001 01 40 00 80 eth0\n\
                       24067400000000000000000000000002 01 40 00 80 eth1";

        let result = parse_ipv6_from_proc_content(content, Some("eth1"));
        assert!(result.is_ok());
        let addr = result.unwrap();
        assert_eq!(addr.to_string(), "2406:7400::2");
    }

    #[test]
    fn test_parse_ipv6_from_proc_content_excludes_temporary() {
        // The kernel reports a temporary privacy address with flags 0x01
        // (IFA_F_TEMPORARY).
        let content = "24067400000000000000000000000001 01 40 00 01 eth0\n\
                       24067400000000000000000000000002 01 40 00 80 eth0";

        let result = parse_ipv6_from_proc_content(content, None);
        assert!(result.is_ok());
        let addr = result.unwrap();
        assert_eq!(addr.to_string(), "2406:7400::2");
    }

    #[test]
    fn test_parse_ipv6_from_proc_content_excludes_deprecated() {
        // The kernel reports a deprecated SLAAC address with flags 0x20
        // (IFA_F_DEPRECATED) and a usable SLAAC address with 0x00.
        // The deprecated address is listed first and must not be selected.
        let content = "24067400000000000000000000000001 01 40 00 20 eth0\n\
                       24067400000000000000000000000002 01 40 00 00 eth0";

        let result = parse_ipv6_from_proc_content(content, None);
        assert_eq!(result.unwrap().to_string(), "2406:7400::2");
    }

    #[test]
    fn test_parse_ipv6_from_proc_content_excludes_tentative() {
        let content = "24067400000000000000000000000001 01 40 00 40 eth0\n\
                       24067400000000000000000000000002 01 40 00 80 eth0";

        let result = parse_ipv6_from_proc_content(content, None);
        assert_eq!(result.unwrap().to_string(), "2406:7400::2");
    }

    #[test]
    fn test_parse_ipv6_from_proc_content_excludes_dad_failed() {
        let content = "24067400000000000000000000000001 01 40 00 08 eth0\n\
                       24067400000000000000000000000002 01 40 00 80 eth0";

        let result = parse_ipv6_from_proc_content(content, None);
        assert_eq!(result.unwrap().to_string(), "2406:7400::2");
    }

    #[test]
    fn test_parse_ipv6_from_proc_content_excludes_deprecated_flag_combinations() {
        // 0xa0 is IFA_F_DEPRECATED | IFA_F_PERMANENT.
        let content = "24067400000000000000000000000001 01 40 00 a0 eth0\n\
                       24067400000000000000000000000002 01 40 00 80 eth0";

        let result = parse_ipv6_from_proc_content(content, None);
        assert_eq!(result.unwrap().to_string(), "2406:7400::2");
    }

    #[test]
    fn test_parse_ipv6_from_proc_content_excludes_non_global() {
        let content = "24067400000000000000000000000001 01 40 20 80 eth0\n\
                       24067400000000000000000000000002 01 40 00 80 eth0";

        let result = parse_ipv6_from_proc_content(content, None);
        assert!(result.is_ok());
        let addr = result.unwrap();
        assert_eq!(addr.to_string(), "2406:7400::2");
    }

    #[test]
    fn test_parse_ipv6_from_proc_content_excludes_documentation_and_ula() {
        // Docker bridges often use 2001:db8::/32 and Tailscale uses fd7a::/48;
        // Linux reports scope 0x00 for both, but neither is publicly routable.
        let content = "20010db8000100000000000000000001 0c 40 00 82 docker0\n\
                       fd7a115ca1e0000000000000b433681a 04 80 00 80 tailscale0\n\
                       3fff0000000000000000000000000001 05 40 00 80 dummy0\n\
                       2406740000635f5b1ac04dfffe033cea 02 40 00 00 enp7s0";

        let result = parse_ipv6_from_proc_content(content, None);
        assert_eq!(
            result.unwrap().to_string(),
            "2406:7400:63:5f5b:1ac0:4dff:fe03:3cea"
        );
    }

    #[test]
    fn test_parse_ipv6_from_proc_content_no_valid_address() {
        let content = "fe80000000000000020c29fffe123456 02 40 20 80 eth0\n\
                       24067400000000000000000000000001 01 40 20 80 eth0";

        let result = parse_ipv6_from_proc_content(content, None);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("No usable global IPv6 address found")
        );
    }

    #[test]
    fn test_parse_ipv6_from_proc_content_errors_when_all_global_addresses_are_unusable() {
        let content = "24067400000000000000000000000001 01 40 00 20 eth0\n\
                       24067400000000000000000000000002 01 40 00 40 eth0\n\
                       24067400000000000000000000000003 01 40 00 08 eth0";

        let result = parse_ipv6_from_proc_content(content, None);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("No usable global IPv6 address found")
        );
    }

    #[test]
    fn test_parse_ipv6_from_proc_content_empty_content() {
        let content = "";

        let result = parse_ipv6_from_proc_content(content, None);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("No usable global IPv6 address found")
        );
    }

    #[test]
    fn test_parse_ipv6_from_proc_content_malformed_lines() {
        let content = "invalid_line\n\
                       24067400000000000000000000000001 01 40 00 80 eth0";

        let result = parse_ipv6_from_proc_content(content, None);
        assert!(result.is_ok());
        let addr = result.unwrap();
        assert_eq!(addr.to_string(), "2406:7400::1");
    }

    #[test]
    fn test_step_ignore_when_in_sync() {
        let a: Ipv6Addr = "2406:7400:63:8bfc:1ac0:4dff:fe03:3cea".parse().unwrap();
        assert_eq!(step(Some(a), Some(a), Some(a), Some(a)), StepAction::Ignore);
    }

    #[test]
    fn test_step_sync_on_change() {
        let a: Ipv6Addr = "2406:7400:63:8bfc:1ac0:4dff:fe03:3cea".parse().unwrap();
        let b: Ipv6Addr = "2406:7400:63:8bfc:1ac0:4dff:fe03:0001".parse().unwrap();
        assert_eq!(
            step(Some(a), Some(a), Some(a), Some(b)),
            StepAction::Sync(b)
        );
    }

    #[test]
    fn test_step_sync_on_becomes_available() {
        let a: Ipv6Addr = "2406:7400:63:8bfc:1ac0:4dff:fe03:3cea".parse().unwrap();
        assert_eq!(step(None, None, None, Some(a)), StepAction::Sync(a));
    }

    #[test]
    fn test_step_lost_marks_delivery_stale() {
        let a: Ipv6Addr = "2406:7400:63:8bfc:1ac0:4dff:fe03:3cea".parse().unwrap();
        assert_eq!(step(Some(a), Some(a), Some(a), None), StepAction::Lost);
    }

    #[test]
    fn test_step_still_absent_is_ignore() {
        assert_eq!(step(None, None, None, None), StepAction::Ignore);
    }

    #[test]
    fn test_step_write_failure_retries_while_selection_stable() {
        let a: Ipv6Addr = "2406:7400:63:8bfc:1ac0:4dff:fe03:3cea".parse().unwrap();
        let b: Ipv6Addr = "2406:7400:63:8bfc:1ac0:4dff:fe03:0001".parse().unwrap();
        // B is selected, but the write failed so the file (published) still
        // holds A. The action is driven by the delivery state, not the fact
        // that the selection is "unchanged", so the publication is retried.
        let published = Some(a);
        let signalled = Some(a);
        let observed = Some(b); // the selection is stable at B
        assert_eq!(
            step(observed, published, signalled, Some(b)),
            StepAction::Sync(b)
        );
        assert_eq!(
            step(observed, published, signalled, Some(b)),
            StepAction::Sync(b)
        );
    }

    #[test]
    fn test_step_signal_failure_retries_while_selection_stable() {
        let a: Ipv6Addr = "2406:7400:63:8bfc:1ac0:4dff:fe03:3cea".parse().unwrap();
        let b: Ipv6Addr = "2406:7400:63:8bfc:1ac0:4dff:fe03:0001".parse().unwrap();
        // The file holds B but the signal failed, so DDNS still believes A.
        let observed = Some(b); // selection is stable at B
        assert_eq!(
            step(observed, Some(b), Some(a), Some(b)),
            StepAction::Sync(b)
        );
    }

    /// A -> B (successful write, failed signal) followed by B -> A must republish
    /// A *and* signal DDNS, rather than leaving the stale B snapshot in the output
    /// file. DNS may have picked up B via the periodic fallback during the
    /// failed-signal window, so the real B -> A change must wake DDNS even though
    /// the last successful host signal target already equals A.
    #[test]
    fn test_decision_signal_failure_then_reversion_republishes_and_signals() {
        let a: Ipv6Addr = "2406:7400:63:8bfc:1ac0:4dff:fe03:3cea".parse().unwrap();
        let b: Ipv6Addr = "2406:7400:63:8bfc:1ac0:4dff:fe03:0001".parse().unwrap();

        // Baseline: observed/published/signalled all A.
        let mut observed = Some(a);
        let mut published = Some(a);
        let mut signalled = Some(a);

        // A -> B. The write succeeds (file now B) but the signal fails (the host
        // signal still points at A, though DNS may have polled B).
        let d = decide(observed, published, signalled, Some(b));
        assert_eq!(d.action, StepAction::Sync(b));
        assert!(d.write_file);
        assert!(d.signal);
        observed = Some(b);
        published = Some(b); // simulated successful write
        // signalled stays Some(a) after the failed signal.

        // B -> A. Even though signalled already equals A, this is a real selection
        // change and the file holds the stale B, so both the A rewrite AND the
        // signal are required.
        let d = decide(observed, published, signalled, Some(a));
        assert_eq!(d.action, StepAction::Sync(a));
        assert!(d.write_file, "the stale B snapshot must be rewritten to A");
        assert!(d.signal, "DDNS must be woken for the real B -> A change");
        observed = Some(a);
        published = Some(a); // simulated successful write
        signalled = Some(a); // simulated successful signal

        assert_eq!(observed, Some(a));
        assert_eq!(published, Some(a));
        assert_eq!(signalled, Some(a));
    }

    #[test]
    fn test_decision_reversion_after_failed_write_still_signals() {
        // Review scenario: A is delivered, the selection moves to B but the
        // write of B fails (so the published file still holds A), then the
        // selection reverts to A.
        //
        // The delivery state (published=A, signalled=A) already matches the
        // selection (A), so a delivery-state-only action would be "Ignore" --
        // but this is a real selected-address change (B -> A), so the required
        // signal must not be discarded. The action must be Sync.
        let a: Ipv6Addr = "2406:7400:63:8bfc:1ac0:4dff:fe03:3cea".parse().unwrap();
        let b: Ipv6Addr = "2406:7400:63:8bfc:1ac0:4dff:fe03:0001".parse().unwrap();

        let observed = Some(b); // selection moved A -> B
        let published = Some(a); // write of B failed; the file still holds A
        let signalled = Some(a);

        // Selection reverts to A.
        let d = decide(observed, published, signalled, Some(a));
        assert_eq!(d.transition, ObservedTransition::Changed(b, a));
        assert!(
            !d.write_file,
            "the file already holds A, so no rewrite is needed"
        );
        assert!(d.signal, "DDNS must be woken for the real B -> A change");
        assert_eq!(
            d.action,
            StepAction::Sync(a),
            "a required signal must not be ignored"
        );
    }

    /// A failed forced signal to the same address as the last successful one
    /// must be remembered as pending and retried on the next notification, even
    /// when that notification is otherwise unchanged.
    #[test]
    fn test_decision_failed_forced_signal_is_retried_on_unchanged() {
        // Sequence from the review:
        //  1. A delivered (published=A, signalled=A).
        //  2. Selection -> B, the write of B fails (observed advances to B, the
        //     published file still holds A).
        //  3. Selection -> A: a real B -> A change forces the signal, and that
        //     signal to A fails. The loop resets `signalled` to None so the
        //     pending retry is remembered.
        //  4. The next unchanged notification must still request the signal.
        let a: Ipv6Addr = "2406:7400:63:8bfc:1ac0:4dff:fe03:3cea".parse().unwrap();
        let b: Ipv6Addr = "2406:7400:63:8bfc:1ac0:4dff:fe03:0001".parse().unwrap();

        // 1. A delivered.
        let mut observed = Some(a);
        let published = Some(a);
        let mut signalled = Some(a);

        // 2. Selection -> B, write of B fails (observed advances, the file keeps
        //    A; the signal is not attempted because the file does not yet hold B).
        let d_write_b = decide(observed, published, signalled, Some(b));
        assert!(d_write_b.write_file);
        assert!(d_write_b.signal);
        observed = Some(b);
        // write failed: published stays A.

        // 3. Selection -> A: a real change forces the signal, which fails.
        let d_revert = decide(observed, published, signalled, Some(a));
        assert!(!d_revert.write_file, "the file already holds A");
        assert!(
            d_revert.signal,
            "the real B -> A change must force a signal"
        );
        assert_eq!(d_revert.action, StepAction::Sync(a));
        observed = Some(a);
        // the forced signal to A failed -> the loop resets signalled to None.
        signalled = None;

        // 4. Next unchanged notification: the pending signal must be retried.
        let d_next = decide(observed, published, signalled, Some(a));
        assert_eq!(d_next.transition, ObservedTransition::Unchanged);
        assert!(!d_next.write_file);
        assert!(
            d_next.signal,
            "the failed forced signal must be retried even when the selection is unchanged"
        );
        assert_eq!(
            d_next.action,
            StepAction::Sync(a),
            "an unchanged notification with a pending signal must Sync, not Ignore"
        );

        // Sanity: without the reset (signalled still A) the unchanged
        // notification would look in-sync and drop the retry -- the bug.
        let without_reset = decide(observed, published, Some(a), Some(a));
        assert!(
            !without_reset.signal,
            "confirms the signalled reset is what enables the retry"
        );
    }

    /// The action must never contradict the write/signal requirements: whenever
    /// a write or signal is required, the action is Sync (never Ignore or Lost).
    /// This is checked exhaustively over every combination of the four state
    /// variables so the Decision flags and the action cannot diverge.
    #[test]
    fn test_decision_action_never_discards_required_work() {
        let a: Ipv6Addr = "2406:7400:63:8bfc:1ac0:4dff:fe03:3cea".parse().unwrap();
        let b: Ipv6Addr = "2406:7400:63:8bfc:1ac0:4dff:fe03:0001".parse().unwrap();
        let options = [None, Some(a), Some(b)];
        for observed in options {
            for published in options {
                for signalled in options {
                    for current in options {
                        let d = decide(observed, published, signalled, current);
                        if d.signal || d.write_file {
                            let expected =
                                current.expect("write/signal requires a usable selection");
                            assert!(
                                matches!(d.action, StepAction::Sync(c) if c == expected),
                                "action {:?} discards a required write/signal for observed={:?} published={:?} signalled={:?} current={:?}",
                                d.action,
                                observed,
                                published,
                                signalled,
                                current
                            );
                        }
                    }
                }
            }
        }
    }

    const GLOBAL_ETH0: &str = "2406740000638bfc1ac04dfffe033cea 01 40 00 80 enp7s0";

    #[test]
    fn test_select_and_step_unchanged_is_ignored() {
        let addr: Ipv6Addr = "2406:7400:63:8bfc:1ac0:4dff:fe03:3cea".parse().unwrap();
        let selected = select_from_proc_content(GLOBAL_ETH0, Some("enp7s0"));
        assert_eq!(selected, Some(addr));
        assert_eq!(
            step(Some(addr), Some(addr), Some(addr), selected),
            StepAction::Ignore
        );
    }

    #[test]
    fn test_select_and_step_change_syncs() {
        let old: Ipv6Addr = "2406:7400:63:8bfc:1ac0:4dff:fe03:3cea".parse().unwrap();
        let new_content = "2406740000638bfc1ac04dfffe030001 01 40 00 80 enp7s0";
        let expected: Ipv6Addr = "2406:7400:63:8bfc:1ac0:4dff:fe03:0001".parse().unwrap();
        let selected = select_from_proc_content(new_content, Some("enp7s0"));
        assert_eq!(selected, Some(expected));
        assert_eq!(
            step(Some(old), Some(old), Some(old), selected),
            StepAction::Sync(expected)
        );
    }

    #[test]
    fn test_select_and_step_different_interface_is_ignored() {
        // A real /proc/net/if_inet6 snapshot: the unchanged global address on
        // enp7s0 plus a newly announced docker0/veth address. With the filter
        // set, the selected enp7s0 address is unchanged, so no sync/signal.
        let addr: Ipv6Addr = "2406:7400:63:8bfc:1ac0:4dff:fe03:3cea".parse().unwrap();
        let content = "2406740000638bfc1ac04dfffe033cea 01 40 00 80 enp7s0\n20010db8000000000000000000000099 01 40 00 80 docker0";
        let selected = select_from_proc_content(content, Some("enp7s0"));
        assert_eq!(selected, Some(addr));
        assert_eq!(
            step(Some(addr), Some(addr), Some(addr), selected),
            StepAction::Ignore
        );
    }

    #[test]
    fn test_select_and_step_link_local_only_is_ignored() {
        // A link-local event with no usable global address for the interface.
        let content = "fe80000000000000020c29fffe123456 02 40 20 80 enp7s0";
        let selected = select_from_proc_content(content, Some("enp7s0"));
        assert_eq!(selected, None);
        assert_eq!(step(None, None, None, selected), StepAction::Ignore);
    }

    #[test]
    fn test_select_and_step_loss_then_reappearance() {
        let addr: Ipv6Addr = "2406:7400:63:8bfc:1ac0:4dff:fe03:3cea".parse().unwrap();

        // Usable address disappears (e.g. tentative/deprecated momentarily).
        let gone_content = "2406740000638bfc1ac04dfffe033cea 01 40 40 80 enp7s0";
        let lost = select_from_proc_content(gone_content, Some("enp7s0"));
        assert_eq!(lost, None);
        assert_eq!(
            step(Some(addr), Some(addr), Some(addr), lost),
            StepAction::Lost
        );

        // Same address becomes usable again: the delivery state was dropped on
        // loss, so this syncs (publishes + signals) again.
        let back_content = "2406740000638bfc1ac04dfffe033cea 01 40 00 80 enp7s0";
        let back = select_from_proc_content(back_content, Some("enp7s0"));
        assert_eq!(back, Some(addr));
        assert_eq!(step(None, None, None, back), StepAction::Sync(addr));
    }

    #[test]
    fn test_select_and_step_unusable_then_usable_same_address() {
        let addr: Ipv6Addr = "2406:7400:63:8bfc:1ac0:4dff:fe03:3cea".parse().unwrap();
        // Deprecated first -> not selectable -> None; still nothing delivered.
        let deprecated = "2406740000638bfc1ac04dfffe033cea 01 40 00 20 enp7s0";
        let deprecated_selected = select_from_proc_content(deprecated, Some("enp7s0"));
        assert_eq!(deprecated_selected, None);
        assert_eq!(
            step(None, None, None, deprecated_selected),
            StepAction::Ignore
        );
        // Then becomes usable: syncs even though it is the first usable address.
        let usable = "2406740000638bfc1ac04dfffe033cea 01 40 00 80 enp7s0";
        let usable_selected = select_from_proc_content(usable, Some("enp7s0"));
        assert_eq!(usable_selected, Some(addr));
        assert_eq!(
            step(None, None, None, usable_selected),
            StepAction::Sync(addr)
        );
    }

    #[test]
    fn test_step_loss_then_reappearance_advances_state() {
        // Drive loss then reappearance through the same mutable delivery state
        // the monitor advances, mirroring the production loop.
        let addr: Ipv6Addr = "2406:7400:63:8bfc:1ac0:4dff:fe03:3cea".parse().unwrap();
        let mut published: Option<Ipv6Addr> = Some(addr);
        let mut signalled: Option<Ipv6Addr> = Some(addr);

        // Loss: the address becomes tentative and is no longer selectable.
        let gone = "2406740000638bfc1ac04dfffe033cea 01 40 40 80 enp7s0";
        let selected = select_from_proc_content(gone, Some("enp7s0"));
        assert_eq!(selected, None);
        let observed = Some(addr); // the address was selected before being lost
        match step(observed, published, signalled, selected) {
            StepAction::Lost => {
                published = None;
                signalled = None;
            }
            other => panic!("expected Lost, got {other:?}"),
        }
        assert_eq!(published, None);

        // Reappearance: the same address is usable again. With the delivery
        // state dropped, this must sync (publish + signal) even though the
        // address is identical to the pre-loss value.
        let back = "2406740000638bfc1ac04dfffe033cea 01 40 00 80 enp7s0";
        let selected = select_from_proc_content(back, Some("enp7s0"));
        assert_eq!(selected, Some(addr));
        match step(None, published, signalled, selected) {
            StepAction::Sync(_) => {
                published = selected;
                signalled = selected;
            }
            other => panic!("expected Sync (reappearance), got {other:?}"),
        }
        assert_eq!(published, Some(addr));
        assert_eq!(signalled, Some(addr));
    }

    #[test]
    fn test_step_repeated_absent_is_ignore_not_lost() {
        // After a loss has dropped the delivery state, further absent
        // notifications are ignored rather than lost, so the "became
        // unavailable" message is emitted only once.
        let gone = "fe80000000000000020c29fffe123456 02 40 20 80 enp7s0";
        let selected = select_from_proc_content(gone, Some("enp7s0"));
        assert_eq!(selected, None);
        assert_eq!(step(None, None, None, selected), StepAction::Ignore);
    }

    #[test]
    fn test_observed_transition_classifies_selection_change() {
        let a: Ipv6Addr = "2406:7400:63:8bfc:1ac0:4dff:fe03:3cea".parse().unwrap();
        let b: Ipv6Addr = "2406:7400:63:8bfc:1ac0:4dff:fe03:0001".parse().unwrap();
        assert_eq!(
            observed_transition(None, None),
            ObservedTransition::Unchanged
        );
        assert_eq!(
            observed_transition(Some(a), Some(a)),
            ObservedTransition::Unchanged
        );
        assert_eq!(
            observed_transition(None, Some(a)),
            ObservedTransition::BecameAvailable(a)
        );
        assert_eq!(
            observed_transition(Some(a), Some(b)),
            ObservedTransition::Changed(a, b)
        );
        assert_eq!(
            observed_transition(Some(a), None),
            ObservedTransition::BecameUnavailable(a)
        );
    }

    #[test]
    fn test_observed_loss_logged_after_failed_publication() {
        // A selected address whose publication failed, then disappears: the
        // delivery state never held it (published stayed None), but the
        // observed selection transitioned Some -> None, so it must still be
        // reported as "became unavailable" even though the delivery action is
        // Ignore.
        let b: Ipv6Addr = "2406:7400:63:8bfc:1ac0:4dff:fe03:0001".parse().unwrap();
        let decision = decide(Some(b), None, None, None);
        assert_eq!(
            decision.transition,
            ObservedTransition::BecameUnavailable(b)
        );
        assert_eq!(decision.action, StepAction::Ignore);
    }

    #[test]
    fn test_observed_loss_reports_selected_not_published() {
        // From a delivered address A, B appears (its write fails, so the file
        // still holds A) and then B disappears. The loss must be reported as B
        // (the selected address), not A (what the file holds).
        let a: Ipv6Addr = "2406:7400:63:8bfc:1ac0:4dff:fe03:3cea".parse().unwrap();
        let b: Ipv6Addr = "2406:7400:63:8bfc:1ac0:4dff:fe03:0001".parse().unwrap();
        let decision = decide(Some(b), Some(a), Some(a), None);
        assert_eq!(
            decision.transition,
            ObservedTransition::BecameUnavailable(b)
        );
        assert_eq!(decision.action, StepAction::Lost);
    }

    #[test]
    fn test_parse_ipv6_from_proc_content_interface_not_found() {
        let content = "24067400000000000000000000000001 01 40 00 80 eth0";

        let result = parse_ipv6_from_proc_content(content, Some("eth1"));
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("No usable global IPv6 address found on interface eth1")
        );
    }

    fn make_addr_info(
        addr: &str,
        ifindex: u32,
        iface: &str,
        scope: u8,
        flags: u32,
        cacheinfo: Option<AddressCacheInfo>,
    ) -> Ipv6AddressInfo {
        Ipv6AddressInfo {
            addr: addr.parse().unwrap(),
            ifindex,
            prefix_len: 64,
            scope,
            flags,
            interface: iface.to_string(),
            cacheinfo,
            reachability: RouteReachability::Unknown,
        }
    }

    fn make_rta(rta_type: u16, value: &[u8]) -> Vec<u8> {
        let len = RTA_HDRLEN + value.len();
        let aligned = nlmsg_align(len);
        let mut out = vec![0u8; aligned];
        out[0..2].copy_from_slice(&(len as u16).to_ne_bytes());
        out[2..4].copy_from_slice(&rta_type.to_ne_bytes());
        out[4..4 + value.len()].copy_from_slice(value);
        out
    }

    fn make_nlmsg(msg_type: u16, flags: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
        let len = NLMSG_HDRLEN + payload.len();
        let aligned = nlmsg_align(len);
        let mut out = vec![0u8; aligned];
        out[0..4].copy_from_slice(&(len as u32).to_ne_bytes());
        out[4..6].copy_from_slice(&msg_type.to_ne_bytes());
        out[6..8].copy_from_slice(&flags.to_ne_bytes());
        out[8..12].copy_from_slice(&seq.to_ne_bytes());
        out[NLMSG_HDRLEN..NLMSG_HDRLEN + payload.len()].copy_from_slice(payload);
        out
    }

    #[test]
    fn test_select_from_addresses_prefers_longest_preferred_lifetime() {
        // Reproduces /proc/net/if_inet6 listing two stale un-deprecated prefixes
        // before the newly delegated prefix with the longest remaining lifetime.
        let stale_9d39 = make_addr_info(
            "2406:7400:63:9d39:1ac0:4dff:fe03:3cea",
            2,
            "enp7s0",
            RT_SCOPE_UNIVERSE,
            0x300,
            Some(AddressCacheInfo {
                preferred_lft: 32312,
                valid_lft: 32312,
                cstamp: 28192424,
                tstamp: 32134509,
            }),
        );
        let stale_b241 = make_addr_info(
            "2406:7400:63:b241:1ac0:4dff:fe03:3cea",
            2,
            "enp7s0",
            RT_SCOPE_UNIVERSE,
            0x300,
            Some(AddressCacheInfo {
                preferred_lft: 29621,
                valid_lft: 29621,
                cstamp: 14963470,
                tstamp: 28155145,
            }),
        );
        let fresh_5f5b = make_addr_info(
            "2406:7400:63:5f5b:1ac0:4dff:fe03:3cea",
            2,
            "enp7s0",
            RT_SCOPE_UNIVERSE,
            0x300,
            Some(AddressCacheInfo {
                preferred_lft: 71881,
                valid_lft: 71881,
                cstamp: 32149600,
                tstamp: 33554341,
            }),
        );

        let mut addrs = vec![stale_9d39, stale_b241, fresh_5f5b.clone()];
        assert_eq!(
            select_from_addresses(&addrs, Some("enp7s0"), &[]),
            Some(fresh_5f5b.addr)
        );

        // Sorting and formatting in if_inet6 format must cause the file reader
        // (used by containerized ddns) to select the exact same address.
        sort_addresses_by_preference(&mut addrs, &[]);
        let formatted = format_if_inet6(&addrs);
        assert_eq!(
            parse_ipv6_from_proc_content(&formatted, Some("enp7s0")).unwrap(),
            fresh_5f5b.addr
        );
    }

    #[test]
    fn test_select_from_addresses_tiebreaks_by_valid_lft_then_cstamp_then_tstamp() {
        // Equal preferred_lft -> longer valid_lft wins.
        let a = make_addr_info(
            "2406:7400:1::1",
            2,
            "enp7s0",
            RT_SCOPE_UNIVERSE,
            0,
            Some(AddressCacheInfo {
                preferred_lft: 3600,
                valid_lft: 7200,
                cstamp: 500,
                tstamp: 600,
            }),
        );
        let b = make_addr_info(
            "2406:7400:2::1",
            2,
            "enp7s0",
            RT_SCOPE_UNIVERSE,
            0,
            Some(AddressCacheInfo {
                preferred_lft: 3600,
                valid_lft: 86400,
                cstamp: 100,
                tstamp: 200,
            }),
        );
        assert_eq!(
            select_from_addresses(&[a, b.clone()], Some("enp7s0"), &[]),
            Some(b.addr)
        );

        // Equal preferred_lft & valid_lft -> most recent cstamp wins.
        let older = make_addr_info(
            "2406:7400:3::1",
            2,
            "enp7s0",
            RT_SCOPE_UNIVERSE,
            0,
            Some(AddressCacheInfo {
                preferred_lft: 86400,
                valid_lft: 86400,
                cstamp: 1000,
                tstamp: 5000,
            }),
        );
        let newer = make_addr_info(
            "2406:7400:4::1",
            2,
            "enp7s0",
            RT_SCOPE_UNIVERSE,
            0,
            Some(AddressCacheInfo {
                preferred_lft: 86400,
                valid_lft: 86400,
                cstamp: 2000,
                tstamp: 2000,
            }),
        );
        assert_eq!(
            select_from_addresses(&[older, newer.clone()], Some("enp7s0"), &[]),
            Some(newer.addr)
        );

        // Equal preferred_lft, valid_lft, & cstamp -> most recent tstamp wins.
        let t_old = make_addr_info(
            "2406:7400:5::1",
            2,
            "enp7s0",
            RT_SCOPE_UNIVERSE,
            0,
            Some(AddressCacheInfo {
                preferred_lft: 86400,
                valid_lft: 86400,
                cstamp: 2000,
                tstamp: 2100,
            }),
        );
        let t_new = make_addr_info(
            "2406:7400:6::1",
            2,
            "enp7s0",
            RT_SCOPE_UNIVERSE,
            0,
            Some(AddressCacheInfo {
                preferred_lft: 86400,
                valid_lft: 86400,
                cstamp: 2000,
                tstamp: 2500,
            }),
        );
        assert_eq!(
            select_from_addresses(&[t_old, t_new.clone()], Some("enp7s0"), &[]),
            Some(t_new.addr)
        );
    }

    #[test]
    fn test_select_from_addresses_excludes_zero_preferred_lifetime_and_unusable_flags() {
        let zero_pref = make_addr_info(
            "2406:7400:1::1",
            2,
            "enp7s0",
            RT_SCOPE_UNIVERSE,
            0, // IFA_F_DEPRECATED not set, but preferred_lft == 0
            Some(AddressCacheInfo {
                preferred_lft: 0,
                valid_lft: 86400,
                cstamp: 9999,
                tstamp: 9999,
            }),
        );
        let temp = make_addr_info(
            "2406:7400:2::1",
            2,
            "enp7s0",
            RT_SCOPE_UNIVERSE,
            IFA_F_TEMPORARY,
            Some(AddressCacheInfo {
                preferred_lft: 86400,
                valid_lft: 86400,
                cstamp: 9999,
                tstamp: 9999,
            }),
        );
        let tentative = make_addr_info(
            "2406:7400:3::1",
            2,
            "enp7s0",
            RT_SCOPE_UNIVERSE,
            IFA_F_TENTATIVE,
            Some(AddressCacheInfo {
                preferred_lft: 86400,
                valid_lft: 86400,
                cstamp: 9999,
                tstamp: 9999,
            }),
        );
        let doc_docker = make_addr_info(
            "2001:db8:1::1",
            12,
            "docker0",
            RT_SCOPE_UNIVERSE,
            IFA_F_PERMANENT,
            Some(AddressCacheInfo {
                preferred_lft: u32::MAX,
                valid_lft: u32::MAX,
                cstamp: 100,
                tstamp: 100,
            }),
        );
        let ula_tailscale = make_addr_info(
            "fd7a:115c:a1e0::1",
            4,
            "tailscale0",
            RT_SCOPE_UNIVERSE,
            IFA_F_PERMANENT,
            Some(AddressCacheInfo {
                preferred_lft: u32::MAX,
                valid_lft: u32::MAX,
                cstamp: 100,
                tstamp: 100,
            }),
        );
        let link_local = make_addr_info(
            "fe80::1",
            2,
            "enp7s0",
            RT_SCOPE_LINK,
            IFA_F_PERMANENT,
            Some(AddressCacheInfo {
                preferred_lft: u32::MAX,
                valid_lft: u32::MAX,
                cstamp: 100,
                tstamp: 100,
            }),
        );
        let usable = make_addr_info(
            "2406:7400:4::1",
            2,
            "enp7s0",
            RT_SCOPE_UNIVERSE,
            0x300,
            Some(AddressCacheInfo {
                preferred_lft: 3600,
                valid_lft: 7200,
                cstamp: 100,
                tstamp: 100,
            }),
        );

        let mut addrs = vec![
            zero_pref.clone(),
            temp,
            tentative,
            doc_docker,
            ula_tailscale,
            link_local,
            usable.clone(),
        ];
        assert_eq!(select_from_addresses(&addrs, None, &[]), Some(usable.addr));
        assert_eq!(
            select_from_addresses(&addrs, Some("enp7s0"), &[]),
            Some(usable.addr)
        );

        // Verify round-trip: even if only zero_pref is present, format_if_inet6
        // marks it deprecated so parse_ipv6_from_proc_content rejects it too.
        sort_addresses_by_preference(&mut addrs, &[]);
        let formatted = format_if_inet6(&addrs);
        assert_eq!(
            parse_ipv6_from_proc_content(&formatted, None).unwrap(),
            usable.addr
        );
        assert_eq!(
            parse_ipv6_from_proc_content(&formatted, Some("enp7s0")).unwrap(),
            usable.addr
        );
        assert!(
            parse_ipv6_from_proc_content(&format_if_inet6(&[zero_pref]), Some("enp7s0")).is_err()
        );
    }

    #[test]
    fn test_default_route_interface_selected_before_lifetime_ranking() {
        // Non-WAN interface has a permanent public GUA (u32::MAX), while the
        // public-facing default-route interface enp7s0 has finite SLAAC leases.
        // Also includes non-routable permanent addresses on docker0/tailscale0.
        let docker0 = make_addr_info(
            "2001:db8:1::1",
            12,
            "docker0",
            RT_SCOPE_UNIVERSE,
            IFA_F_PERMANENT,
            Some(AddressCacheInfo {
                preferred_lft: u32::MAX,
                valid_lft: u32::MAX,
                cstamp: 50,
                tstamp: 50,
            }),
        );
        let tailscale0 = make_addr_info(
            "fd7a:115c:a1e0::1",
            4,
            "tailscale0",
            RT_SCOPE_UNIVERSE,
            IFA_F_PERMANENT,
            Some(AddressCacheInfo {
                preferred_lft: u32::MAX,
                valid_lft: u32::MAX,
                cstamp: 50,
                tstamp: 50,
            }),
        );
        let lan_bridge_static_gua = make_addr_info(
            "2406:7400:63:aaaa::1",
            9,
            "br-lan",
            RT_SCOPE_UNIVERSE,
            IFA_F_PERMANENT,
            Some(AddressCacheInfo {
                preferred_lft: u32::MAX,
                valid_lft: u32::MAX,
                cstamp: 50,
                tstamp: 50,
            }),
        );
        let wan_stale = make_addr_info(
            "2406:7400:63:9d39::1",
            2,
            "enp7s0",
            RT_SCOPE_UNIVERSE,
            0x300,
            Some(AddressCacheInfo {
                preferred_lft: 30000,
                valid_lft: 30000,
                cstamp: 1000,
                tstamp: 2000,
            }),
        );
        let wan_fresh = make_addr_info(
            "2406:7400:63:5f5b::1",
            2,
            "enp7s0",
            RT_SCOPE_UNIVERSE,
            0x300,
            Some(AddressCacheInfo {
                preferred_lft: 72000,
                valid_lft: 72000,
                cstamp: 3000,
                tstamp: 4000,
            }),
        );

        let default_hops = vec![DefaultRouteHop {
            oif: 2,
            linkdown: false,
            metric: 100,
            ra_pref: 1,
            src_prefix: None,
        }]; // enp7s0 carries the IPv6 default route
        let mut addrs = vec![
            docker0,
            tailscale0,
            lan_bridge_static_gua.clone(),
            wan_stale,
            wan_fresh.clone(),
        ];

        sort_addresses_by_preference(&mut addrs, &default_hops);
        let formatted = format_if_inet6(&addrs);

        // Unfiltered selection (both netlink and formatted file) must pick the
        // freshest address on the default-route interface enp7s0, NOT docker0,
        // tailscale0, or the permanent GUA on br-lan.
        assert_eq!(
            select_from_addresses(&addrs, None, &default_hops),
            Some(wan_fresh.addr)
        );
        assert_eq!(
            parse_ipv6_from_proc_content(&formatted, None).unwrap(),
            wan_fresh.addr
        );
        // Line 1 of the generated file must be enp7s0's fresh address.
        assert!(formatted.lines().next().unwrap().ends_with("enp7s0"));

        // Explicit interface filters still agree between netlink and formatted file.
        for filter in [
            None,
            Some("enp7s0"),
            Some("br-lan"),
            Some("docker0"),
            Some("tailscale0"),
            Some("eth9"),
        ] {
            assert_eq!(
                select_from_addresses(&addrs, filter, &default_hops),
                parse_ipv6_from_proc_content(&formatted, filter).ok(),
                "mismatch for filter={filter:?}"
            );
        }
        assert_eq!(
            select_from_addresses(&addrs, Some("br-lan"), &default_hops),
            Some(lan_bridge_static_gua.addr)
        );
    }

    #[test]
    fn test_filter_proc_content_by_interface_keeps_monitor_and_container_aligned() {
        let raw = "20010db8000100000000000000000001 0c 40 00 82  docker0\n\
                   240674000063aaaa0000000000000001 09 40 00 80   br-lan\n\
                   2406740000635f5b1ac04dfffe033cea 02 40 00 00   enp7s0\n";

        let filtered = filter_proc_content_by_interface(raw, Some("enp7s0"));
        assert_eq!(filtered.lines().count(), 1);
        // Even a container without an explicit `interface` setting picks enp7s0.
        assert_eq!(
            parse_ipv6_from_proc_content(&filtered, None)
                .unwrap()
                .to_string(),
            "2406:7400:63:5f5b:1ac0:4dff:fe03:3cea"
        );
    }

    #[test]
    fn test_parse_rtm_newroute_and_ranking() {
        // Default route on ifindex=5, metric=200, medium pref (0).
        let mut r1 = vec![0u8; RTMSG_LEN];
        r1[0] = AF_INET6;
        r1[4] = RT_TABLE_MAIN as u8;
        r1[7] = RTN_UNICAST;
        r1.extend_from_slice(&make_rta(RTA_OIF, &5u32.to_ne_bytes()));
        r1.extend_from_slice(&make_rta(RTA_PRIORITY, &200u32.to_ne_bytes()));
        r1.extend_from_slice(&make_rta(RTA_PREF, &[0u8]));

        // Default route on ifindex=2, metric=100, high pref (1).
        let mut r2 = vec![0u8; RTMSG_LEN];
        r2[0] = AF_INET6;
        r2[4] = RT_TABLE_MAIN as u8;
        r2[7] = RTN_UNICAST;
        r2.extend_from_slice(&make_rta(RTA_OIF, &2u32.to_ne_bytes()));
        r2.extend_from_slice(&make_rta(RTA_PRIORITY, &100u32.to_ne_bytes()));
        r2.extend_from_slice(&make_rta(RTA_PREF, &[1u8]));

        // Default route on ifindex=3, metric=100, low pref (3) — loses RA pref tiebreak to ifindex=2.
        let mut r3 = vec![0u8; RTMSG_LEN];
        r3[0] = AF_INET6;
        r3[4] = RT_TABLE_MAIN as u8;
        r3[7] = RTN_UNICAST;
        r3.extend_from_slice(&make_rta(RTA_OIF, &3u32.to_ne_bytes()));
        r3.extend_from_slice(&make_rta(RTA_PRIORITY, &100u32.to_ne_bytes()));
        r3.extend_from_slice(&make_rta(RTA_PREF, &[3u8]));

        // Non-default route (dst_len=64) must be ignored.
        let mut non_default = vec![0u8; RTMSG_LEN];
        non_default[0] = AF_INET6;
        non_default[1] = 64;
        non_default[4] = RT_TABLE_MAIN as u8;
        non_default[7] = RTN_UNICAST;
        non_default.extend_from_slice(&make_rta(RTA_OIF, &9u32.to_ne_bytes()));
        assert!(parse_rtm_newroute(&non_default).is_none());

        // Non-main routing table must be ignored.
        let mut other_table = vec![0u8; RTMSG_LEN];
        other_table[0] = AF_INET6;
        other_table[4] = 100;
        other_table[7] = RTN_UNICAST;
        other_table.extend_from_slice(&make_rta(RTA_OIF, &9u32.to_ne_bytes()));
        assert!(parse_rtm_newroute(&other_table).is_none());

        let parsed: Vec<ParsedDefaultRoute> = [r1, r2, r3]
            .iter()
            .filter_map(|p| parse_rtm_newroute(p))
            .collect();
        let hops = resolve_default_route_hops(parsed, &HashMap::new());

        let a5 = make_addr_info("2406:7400:5::1", 5, "wan5", RT_SCOPE_UNIVERSE, 0, None);
        let a2 = make_addr_info("2406:7400:2::1", 2, "wan2", RT_SCOPE_UNIVERSE, 0, None);
        let a3 = make_addr_info("2406:7400:3::1", 3, "wan3", RT_SCOPE_UNIVERSE, 0, None);
        let mut addrs = vec![a5, a3, a2];
        sort_addresses_by_preference(&mut addrs, &hops);
        let order: Vec<u32> = addrs.iter().map(|a| a.ifindex).collect();
        assert_eq!(order, vec![2, 3, 5]);
    }

    #[test]
    fn test_parse_rtm_newroute_excludes_dead_and_deprioritizes_linkdown() {
        // wan0 (ifindex=2): lowest metric (50), marked dead + linkdown -> must be excluded.
        let mut dead_linkdown = vec![0u8; RTMSG_LEN];
        dead_linkdown[0] = AF_INET6;
        dead_linkdown[4] = RT_TABLE_MAIN as u8;
        dead_linkdown[7] = RTN_UNICAST;
        dead_linkdown[8..12].copy_from_slice(&(RTNH_F_DEAD | RTNH_F_LINKDOWN).to_ne_bytes());
        dead_linkdown.extend_from_slice(&make_rta(RTA_OIF, &2u32.to_ne_bytes()));
        dead_linkdown.extend_from_slice(&make_rta(RTA_PRIORITY, &50u32.to_ne_bytes()));
        assert!(parse_rtm_newroute(&dead_linkdown).is_none());

        // wan1 (ifindex=3): metric 100, linkdown (not dead) -> must rank after live wan2.
        let mut linkdown_only = vec![0u8; RTMSG_LEN];
        linkdown_only[0] = AF_INET6;
        linkdown_only[4] = RT_TABLE_MAIN as u8;
        linkdown_only[7] = RTN_UNICAST;
        linkdown_only[8..12].copy_from_slice(&RTNH_F_LINKDOWN.to_ne_bytes());
        linkdown_only.extend_from_slice(&make_rta(RTA_OIF, &3u32.to_ne_bytes()));
        linkdown_only.extend_from_slice(&make_rta(RTA_PRIORITY, &100u32.to_ne_bytes()));

        // wan2 (ifindex=4): metric 200, live -> must win despite higher metric.
        let mut live = vec![0u8; RTMSG_LEN];
        live[0] = AF_INET6;
        live[4] = RT_TABLE_MAIN as u8;
        live[7] = RTN_UNICAST;
        live.extend_from_slice(&make_rta(RTA_OIF, &4u32.to_ne_bytes()));
        live.extend_from_slice(&make_rta(RTA_PRIORITY, &200u32.to_ne_bytes()));

        let parsed: Vec<ParsedDefaultRoute> = [dead_linkdown, linkdown_only, live]
            .iter()
            .filter_map(|p| parse_rtm_newroute(p))
            .collect();
        let hops = resolve_default_route_hops(parsed, &HashMap::new());
        let a2 = make_addr_info("2406:7400:2::1", 2, "wan0", RT_SCOPE_UNIVERSE, 0, None);
        let a3 = make_addr_info("2406:7400:3::1", 3, "wan1", RT_SCOPE_UNIVERSE, 0, None);
        let a4 = make_addr_info("2406:7400:4::1", 4, "wan2", RT_SCOPE_UNIVERSE, 0, None);
        let mut addrs = vec![a2, a3, a4];
        sort_addresses_by_preference(&mut addrs, &hops);
        let order: Vec<u32> = addrs.iter().map(|a| a.ifindex).collect();
        assert_eq!(order, vec![4, 3, 2]);

        // Multipath route: hop 1 dead, hop 2 linkdown, hop 3 live -> hop 1 dropped, hop 3 before hop 2.
        let make_rtnh = |flags: u8, ifindex: i32| -> [u8; RTNH_HDRLEN] {
            let mut nh = [0u8; RTNH_HDRLEN];
            nh[0..2].copy_from_slice(&(RTNH_HDRLEN as u16).to_ne_bytes());
            nh[2] = flags;
            nh[4..8].copy_from_slice(&ifindex.to_ne_bytes());
            nh
        };
        let mut mp_attr = Vec::new();
        mp_attr.extend_from_slice(&make_rtnh((RTNH_F_DEAD | RTNH_F_LINKDOWN) as u8, 10));
        mp_attr.extend_from_slice(&make_rtnh(RTNH_F_LINKDOWN as u8, 11));
        mp_attr.extend_from_slice(&make_rtnh(0, 12));

        let mut mp_route = vec![0u8; RTMSG_LEN];
        mp_route[0] = AF_INET6;
        mp_route[4] = RT_TABLE_MAIN as u8;
        mp_route[7] = RTN_UNICAST;
        mp_route.extend_from_slice(&make_rta(RTA_MULTIPATH, &mp_attr));
        mp_route.extend_from_slice(&make_rta(RTA_PRIORITY, &100u32.to_ne_bytes()));

        let mp_hops = resolve_default_route_hops(
            parse_rtm_newroute(&mp_route).into_iter().collect(),
            &HashMap::new(),
        );
        let m10 = make_addr_info("2406:7400:10::1", 10, "m10", RT_SCOPE_UNIVERSE, 0, None);
        let m11 = make_addr_info("2406:7400:11::1", 11, "m11", RT_SCOPE_UNIVERSE, 0, None);
        let m12 = make_addr_info("2406:7400:12::1", 12, "m12", RT_SCOPE_UNIVERSE, 0, None);
        let mut mp_addrs = vec![m10, m11, m12];
        sort_addresses_by_preference(&mut mp_addrs, &mp_hops);
        let mp_order: Vec<u32> = mp_addrs.iter().map(|a| a.ifindex).collect();
        assert_eq!(mp_order, vec![12, 11, 10]);
    }

    #[test]
    fn test_resolve_nexthop_ids_and_groups_for_nexthop_compat_mode_zero() {
        // Default route with RTA_NH_ID=100 (nexthop group) and NO inline RTA_OIF
        // (as emitted by the kernel when net.ipv4.nexthop_compat_mode=0).
        let mut route = vec![0u8; RTMSG_LEN];
        route[0] = AF_INET6;
        route[4] = RT_TABLE_MAIN as u8;
        route[7] = RTN_UNICAST;
        route.extend_from_slice(&make_rta(RTA_NH_ID, &100u32.to_ne_bytes()));
        route.extend_from_slice(&make_rta(RTA_PRIORITY, &100u32.to_ne_bytes()));

        let parsed = parse_rtm_newroute(&route).unwrap();
        assert!(parsed.inline_hops.is_empty());
        assert_eq!(parsed.nh_id, Some(100));

        // Build RTM_NEWNEXTHOP payloads:
        // - id 10: oif=2, dead+linkdown -> excluded
        // - id 11: oif=3, linkdown -> deprioritized
        // - id 12: oif=4, live -> wins
        // - id 13: blackhole -> excluded
        // - id 100: group [10, 11, 12, 13]
        let make_nh_oif = |id: u32, oif: u32, flags: u32| -> Vec<u8> {
            let mut p = vec![0u8; NHMSG_LEN];
            p[0] = AF_INET6;
            p[4..8].copy_from_slice(&flags.to_ne_bytes());
            p.extend_from_slice(&make_rta(NHA_ID, &id.to_ne_bytes()));
            p.extend_from_slice(&make_rta(NHA_OIF, &oif.to_ne_bytes()));
            p
        };
        let mut nh_bh = vec![0u8; NHMSG_LEN];
        nh_bh[0] = AF_INET6;
        nh_bh.extend_from_slice(&make_rta(NHA_ID, &13u32.to_ne_bytes()));
        nh_bh.extend_from_slice(&make_rta(NHA_BLACKHOLE, &[]));

        let mut grp_bytes = Vec::new();
        for member_id in [10u32, 11, 12, 13] {
            let mut entry = [0u8; NEXTHOP_GRP_LEN];
            entry[0..4].copy_from_slice(&member_id.to_ne_bytes());
            grp_bytes.extend_from_slice(&entry);
        }
        let mut nh_grp = vec![0u8; NHMSG_LEN];
        nh_grp.extend_from_slice(&make_rta(NHA_ID, &100u32.to_ne_bytes()));
        nh_grp.extend_from_slice(&make_rta(NHA_GROUP, &grp_bytes));

        let mut nexthops = HashMap::new();
        for payload in [
            make_nh_oif(10, 2, RTNH_F_DEAD | RTNH_F_LINKDOWN),
            make_nh_oif(11, 3, RTNH_F_LINKDOWN),
            make_nh_oif(12, 4, 0),
            nh_bh,
            nh_grp,
        ] {
            let entry = parse_rtm_newnexthop(&payload).unwrap();
            nexthops.insert(entry.id, entry);
        }

        let hops = resolve_default_route_hops(vec![parsed], &nexthops);
        let br_perm = make_addr_info(
            "2406:7400:99::1",
            9,
            "br-lan",
            RT_SCOPE_UNIVERSE,
            IFA_F_PERMANENT,
            Some(AddressCacheInfo {
                preferred_lft: u32::MAX,
                valid_lft: u32::MAX,
                cstamp: 10,
                tstamp: 10,
            }),
        );
        let wan_dead = make_addr_info(
            "2406:7400:2::1",
            2,
            "wan0",
            RT_SCOPE_UNIVERSE,
            0,
            Some(AddressCacheInfo {
                preferred_lft: 86400,
                valid_lft: 86400,
                cstamp: 100,
                tstamp: 100,
            }),
        );
        let wan_down = make_addr_info(
            "2406:7400:3::1",
            3,
            "wan1",
            RT_SCOPE_UNIVERSE,
            0,
            Some(AddressCacheInfo {
                preferred_lft: 86400,
                valid_lft: 86400,
                cstamp: 100,
                tstamp: 100,
            }),
        );
        let wan_live = make_addr_info(
            "2406:7400:4::1",
            4,
            "wan2",
            RT_SCOPE_UNIVERSE,
            0,
            Some(AddressCacheInfo {
                preferred_lft: 3600,
                valid_lft: 3600,
                cstamp: 100,
                tstamp: 100,
            }),
        );

        let mut addrs = vec![br_perm, wan_dead, wan_down, wan_live.clone()];
        sort_addresses_by_preference(&mut addrs, &hops);
        assert_eq!(
            select_from_addresses(&addrs, None, &hops),
            Some(wan_live.addr)
        );
        assert_eq!(addrs[0].interface, "wan2");
        assert_eq!(addrs[1].interface, "wan1");
    }

    #[test]
    fn test_source_specific_default_route_matches_wan_prefix_over_bridge() {
        // SADR default route: `default from 2406:7400:1::/64 dev wan0 metric 100`
        let src_prefix: Ipv6Addr = "2406:7400:1::".parse().unwrap();
        let mut sadr = vec![0u8; RTMSG_LEN];
        sadr[0] = AF_INET6;
        sadr[1] = 0; // dst_len = 0 (default route)
        sadr[2] = 64; // src_len = 64
        sadr[4] = RT_TABLE_MAIN as u8;
        sadr[7] = RTN_UNICAST;
        sadr.extend_from_slice(&make_rta(RTA_SRC, &src_prefix.octets()));
        sadr.extend_from_slice(&make_rta(RTA_OIF, &2u32.to_ne_bytes()));
        sadr.extend_from_slice(&make_rta(RTA_PRIORITY, &100u32.to_ne_bytes()));

        let parsed = parse_rtm_newroute(&sadr).unwrap();
        assert_eq!(parsed.src_prefix, Some((src_prefix, 64)));
        let hops = resolve_default_route_hops(vec![parsed], &HashMap::new());

        let bridge_perm = make_addr_info(
            "2406:7400:99::1",
            9,
            "br-lan",
            RT_SCOPE_UNIVERSE,
            IFA_F_PERMANENT,
            Some(AddressCacheInfo {
                preferred_lft: u32::MAX,
                valid_lft: u32::MAX,
                cstamp: 10,
                tstamp: 10,
            }),
        );
        let wan_other_prefix = make_addr_info(
            "2406:7400:2::10",
            2,
            "wan0",
            RT_SCOPE_UNIVERSE,
            0,
            Some(AddressCacheInfo {
                preferred_lft: 86400,
                valid_lft: 86400,
                cstamp: 200,
                tstamp: 200,
            }),
        );
        let wan_matching = make_addr_info(
            "2406:7400:1::10",
            2,
            "wan0",
            RT_SCOPE_UNIVERSE,
            0,
            Some(AddressCacheInfo {
                preferred_lft: 3600,
                valid_lft: 3600,
                cstamp: 100,
                tstamp: 100,
            }),
        );

        let mut addrs = vec![bridge_perm, wan_other_prefix, wan_matching.clone()];
        sort_addresses_by_preference(&mut addrs, &hops);
        assert_eq!(
            select_from_addresses(&addrs, None, &hops),
            Some(wan_matching.addr)
        );
        let formatted = format_if_inet6(&addrs);
        assert_eq!(
            parse_ipv6_from_proc_content(&formatted, None).unwrap(),
            wan_matching.addr
        );
    }

    #[test]
    fn test_policy_routed_uplink_and_source_reject_route_via_kernel_lookup() {
        // Case 1: Policy-routed uplink (table 100, so main-table default_hops is empty).
        // wan0 routes via table 100 (Routable with oif=2); br-lan is Unreachable.
        let mut br_perm = make_addr_info(
            "2406:7400:99::1",
            9,
            "br-lan",
            RT_SCOPE_UNIVERSE,
            IFA_F_PERMANENT,
            Some(AddressCacheInfo {
                preferred_lft: u32::MAX,
                valid_lft: u32::MAX,
                cstamp: 10,
                tstamp: 10,
            }),
        );
        br_perm.reachability = RouteReachability::Unreachable;

        let mut wan_policy = make_addr_info(
            "2406:7400:1::10",
            2,
            "wan0",
            RT_SCOPE_UNIVERSE,
            0,
            Some(AddressCacheInfo {
                preferred_lft: 3600,
                valid_lft: 3600,
                cstamp: 100,
                tstamp: 100,
            }),
        );
        wan_policy.reachability = RouteReachability::Routable(RouteLookup {
            oif: 2,
            linkdown: false,
            metric: 100,
            ra_pref: 0,
        });

        let mut addrs = vec![br_perm, wan_policy.clone()];
        sort_addresses_by_preference(&mut addrs, &[]);
        assert_eq!(
            select_from_addresses(&addrs, None, &[]),
            Some(wan_policy.addr)
        );

        // Case 2: Source-specific reject route on the same uplink (`unreachable default from old`):
        // old_rejected has longer lifetime and a matching main-table default hop,
        // but kernel lookup returned Unreachable -> new_routable must win both
        // with and without --interface.
        let default_hops = vec![DefaultRouteHop {
            oif: 2,
            linkdown: false,
            metric: 100,
            ra_pref: 0,
            src_prefix: None,
        }];
        let mut old_rejected = make_addr_info(
            "2406:7400:11::10",
            2,
            "wan0",
            RT_SCOPE_UNIVERSE,
            0,
            Some(AddressCacheInfo {
                preferred_lft: 86400,
                valid_lft: 86400,
                cstamp: 200,
                tstamp: 200,
            }),
        );
        old_rejected.reachability = RouteReachability::Unreachable;

        let mut new_routable = make_addr_info(
            "2406:7400:1::10",
            2,
            "wan0",
            RT_SCOPE_UNIVERSE,
            0,
            Some(AddressCacheInfo {
                preferred_lft: 3600,
                valid_lft: 3600,
                cstamp: 100,
                tstamp: 100,
            }),
        );
        new_routable.reachability = RouteReachability::Routable(RouteLookup {
            oif: 2,
            linkdown: false,
            metric: 100,
            ra_pref: 0,
        });

        let mut same_if = vec![old_rejected, new_routable.clone()];
        sort_addresses_by_preference(&mut same_if, &default_hops);
        assert_eq!(
            select_from_addresses(&same_if, None, &default_hops),
            Some(new_routable.addr)
        );
        assert_eq!(
            select_from_addresses(&same_if, Some("wan0"), &[]),
            Some(new_routable.addr)
        );
    }

    #[test]
    fn test_parse_route_lookup_response_handles_routable_reject_and_errors() {
        let mut carrier = HashMap::new();
        carrier.insert(2u32, true);
        carrier.insert(3u32, false);

        // Routable response on live oif=2
        let mut r_live = vec![0u8; RTMSG_LEN];
        r_live[0] = AF_INET6;
        r_live[7] = RTN_UNICAST;
        r_live.extend_from_slice(&make_rta(RTA_OIF, &2u32.to_ne_bytes()));
        r_live.extend_from_slice(&make_rta(RTA_PRIORITY, &100u32.to_ne_bytes()));
        let pkt_live = make_nlmsg(RTM_NEWROUTE, 0, 5, &r_live);
        assert_eq!(
            parse_route_lookup_response(&pkt_live, 5, &carrier).unwrap(),
            Some(RouteReachability::Routable(RouteLookup {
                oif: 2,
                linkdown: false,
                metric: 100,
                ra_pref: 0,
            }))
        );

        // Routable response on carrier-down oif=3 -> linkdown=true
        let mut r_down = vec![0u8; RTMSG_LEN];
        r_down[0] = AF_INET6;
        r_down[7] = RTN_UNICAST;
        r_down.extend_from_slice(&make_rta(RTA_OIF, &3u32.to_ne_bytes()));
        r_down.extend_from_slice(&make_rta(RTA_PRIORITY, &100u32.to_ne_bytes()));
        let pkt_down = make_nlmsg(RTM_NEWROUTE, 0, 6, &r_down);
        assert_eq!(
            parse_route_lookup_response(&pkt_down, 6, &carrier).unwrap(),
            Some(RouteReachability::Routable(RouteLookup {
                oif: 3,
                linkdown: true,
                metric: 100,
                ra_pref: 0,
            }))
        );

        // NLMSG_ERROR with -EHOSTUNREACH (-113), -ENETUNREACH (-101), -EACCES (-13), -EINVAL (-22) -> Unreachable
        for errno in [-113i32, -101, -13, -22] {
            let pkt = make_nlmsg(NLMSG_ERROR, 0, 7, &errno.to_ne_bytes());
            assert_eq!(
                parse_route_lookup_response(&pkt, 7, &carrier).unwrap(),
                Some(RouteReachability::Unreachable)
            );
        }

        // Unexpected system error (-ENOMEM = -12) must propagate as Err
        let pkt_err = make_nlmsg(NLMSG_ERROR, 0, 8, &(-12i32).to_ne_bytes());
        assert!(parse_route_lookup_response(&pkt_err, 8, &carrier).is_err());
    }

    #[test]
    fn test_netlink_multicast_groups_subscribes_routes_when_unfiltered() {
        let filtered = netlink_multicast_groups(Some("enp7s0"));
        assert!(filtered.contains(&RTNLGRP_IPV6_IFADDR));
        assert!(filtered.contains(&RTNLGRP_IPV6_ROUTE));
        assert!(filtered.contains(&RTNLGRP_IPV6_RULE));
        assert!(!filtered.contains(&RTNLGRP_LINK));

        let unfiltered = netlink_multicast_groups(None);
        assert!(unfiltered.contains(&RTNLGRP_IPV6_IFADDR));
        assert!(unfiltered.contains(&RTNLGRP_IPV6_ROUTE));
        assert!(unfiltered.contains(&RTNLGRP_IPV6_RULE));
        assert!(unfiltered.contains(&RTNLGRP_LINK));
        assert!(unfiltered.contains(&RTNLGRP_NEXTHOP));
    }

    #[test]
    fn test_parse_rtm_newlink_and_newaddr() {
        // Build RTM_NEWLINK for ifindex=2, name="enp7s0\0", UP|LOWER_UP
        let mut link_payload = vec![0u8; IFINFOMSG_LEN];
        link_payload[4..8].copy_from_slice(&2i32.to_ne_bytes());
        link_payload[8..12].copy_from_slice(&(IFF_UP | IFF_LOWER_UP).to_ne_bytes());
        link_payload.extend_from_slice(&make_rta(IFLA_IFNAME, b"enp7s0\0"));

        let (ifindex, ifname, carrier_up) = parse_rtm_newlink(&link_payload).unwrap();
        assert_eq!(ifindex, 2);
        assert_eq!(ifname, "enp7s0");
        assert!(carrier_up);

        let mut ifnames = HashMap::new();
        ifnames.insert(ifindex, ifname);

        // Build RTM_NEWADDR with IFA_ADDRESS, IFA_FLAGS (0x300), IFA_CACHEINFO
        let addr: Ipv6Addr = "2406:7400:63:5f5b:1ac0:4dff:fe03:3cea".parse().unwrap();
        let mut addr_payload = vec![0u8; IFADDRMSG_LEN];
        addr_payload[0] = AF_INET6;
        addr_payload[1] = 64; // prefix_len
        addr_payload[2] = 0x00; // low 8 bits of flags
        addr_payload[3] = RT_SCOPE_UNIVERSE;
        addr_payload[4..8].copy_from_slice(&2u32.to_ne_bytes());
        addr_payload.extend_from_slice(&make_rta(IFA_ADDRESS, &addr.octets()));
        addr_payload.extend_from_slice(&make_rta(IFA_FLAGS, &0x300u32.to_ne_bytes()));
        let mut ci = [0u8; 16];
        ci[0..4].copy_from_slice(&71881u32.to_ne_bytes());
        ci[4..8].copy_from_slice(&71881u32.to_ne_bytes());
        ci[8..12].copy_from_slice(&32149600u32.to_ne_bytes());
        ci[12..16].copy_from_slice(&33554341u32.to_ne_bytes());
        addr_payload.extend_from_slice(&make_rta(IFA_CACHEINFO, &ci));

        let parsed = parse_rtm_newaddr(&addr_payload, &ifnames).unwrap();
        assert_eq!(parsed.addr, addr);
        assert_eq!(parsed.ifindex, 2);
        assert_eq!(parsed.prefix_len, 64);
        assert_eq!(parsed.scope, RT_SCOPE_UNIVERSE);
        assert_eq!(parsed.flags, 0x300);
        assert_eq!(parsed.interface, "enp7s0");
        assert_eq!(
            parsed.cacheinfo,
            Some(AddressCacheInfo {
                preferred_lft: 71881,
                valid_lft: 71881,
                cstamp: 32149600,
                tstamp: 33554341,
            })
        );

        // IFA_LOCAL must take precedence over IFA_ADDRESS (point-to-point links).
        let local_addr: Ipv6Addr = "2406:7400:aaaa::1".parse().unwrap();
        addr_payload.extend_from_slice(&make_rta(IFA_LOCAL, &local_addr.octets()));
        let parsed_p2p = parse_rtm_newaddr(&addr_payload, &ifnames).unwrap();
        assert_eq!(parsed_p2p.addr, local_addr);
    }

    #[test]
    fn test_parse_nlmsg_packet_multipart_and_interrupt() {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&make_nlmsg(RTM_NEWADDR, 0, 7, &[1, 2, 3, 4]));
        // Wrong sequence number must be ignored.
        pkt.extend_from_slice(&make_nlmsg(RTM_NEWADDR, 0, 99, &[9, 9]));
        pkt.extend_from_slice(&make_nlmsg(
            NLMSG_DONE,
            NLM_F_DUMP_INTR,
            7,
            &0i32.to_ne_bytes(),
        ));

        let mut msgs = Vec::new();
        let (done, interrupted) = parse_nlmsg_packet(&pkt, 7, &mut msgs).unwrap();
        assert!(done);
        assert!(interrupted);
        assert_eq!(msgs, vec![(RTM_NEWADDR, vec![1, 2, 3, 4])]);
    }

    #[test]
    fn test_parse_nlmsg_done_negative_status_fails_after_partial_entries() {
        // Packet 1 yields valid entries; packet 2 yields another entry and then
        // terminates the dump with NLMSG_DONE carrying -ENOMEM (-12).
        let pkt1 = make_nlmsg(RTM_NEWADDR, 0, 11, &[1, 2, 3, 4]);
        let mut pkt2 = Vec::new();
        pkt2.extend_from_slice(&make_nlmsg(RTM_NEWADDR, 0, 11, &[5, 6, 7, 8]));
        pkt2.extend_from_slice(&make_nlmsg(NLMSG_DONE, 0, 11, &(-12i32).to_ne_bytes()));

        let mut msgs = Vec::new();
        let (done1, _) = parse_nlmsg_packet(&pkt1, 11, &mut msgs).unwrap();
        assert!(!done1);
        assert_eq!(msgs.len(), 1);

        let err = parse_nlmsg_packet(&pkt2, 11, &mut msgs).unwrap_err();
        assert!(
            err.to_string().contains("Netlink dump failed"),
            "unexpected error: {err}"
        );

        // Truncated non-empty NLMSG_DONE payload must also fail.
        let truncated = make_nlmsg(NLMSG_DONE, 0, 11, &[0u8, 1u8]);
        let mut msgs2 = Vec::new();
        assert!(parse_nlmsg_packet(&truncated, 11, &mut msgs2).is_err());
    }
}
