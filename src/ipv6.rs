use std::fs;
use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use netlink_sys::{AsyncSocket, AsyncSocketExt, TokioSocket, protocols::NETLINK_ROUTE};
use tokio::signal;

/// RTNLGRP_IPV6_IFADDR multicast group — kernel notifies on IPv6 address changes.
const RTNLGRP_IPV6_IFADDR: u32 = 9;

// Linux IPv6 address flags from <linux/if_addr.h>.
const IFA_F_TEMPORARY: u32 = 0x01;
const IFA_F_DADFAILED: u32 = 0x08;
const IFA_F_DEPRECATED: u32 = 0x20;
const IFA_F_TENTATIVE: u32 = 0x40;
const IFA_F_UNUSABLE: u32 = IFA_F_TEMPORARY | IFA_F_DADFAILED | IFA_F_DEPRECATED | IFA_F_TENTATIVE;
const SCOPE_GLOBAL: u8 = 0x00;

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
        tracing::debug!("Found usable global IPv6 address {addr} on interface {iface}");
        return Ok(addr);
    }

    Err(anyhow::anyhow!(
        "No usable global IPv6 address found{}",
        interface_filter
            .map(|i| format!(" on interface {i}"))
            .unwrap_or_default()
    ))
}

/// Finds a usable global IPv6 address from local network interfaces.
///
/// Reads from the given if_inet6 path and selects an address that is neither temporary,
/// deprecated, tentative, nor DAD-failed.
pub fn find_local_ipv6(if_inet6_path: &str, interface_filter: Option<&str>) -> Result<Ipv6Addr> {
    let content = fs::read_to_string(if_inet6_path)
        .with_context(|| format!("Failed to read {if_inet6_path}"))?;
    parse_ipv6_from_proc_content(&content, interface_filter)
}

/// Path of the kernel's IPv6 address table on the host.
const IF_INET6_PATH: &str = "/proc/net/if_inet6";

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
    // address change during initialization is queued for processing rather than
    // missed.
    let mut socket = TokioSocket::new(NETLINK_ROUTE)?;
    socket.socket_mut().bind_auto()?;
    socket.socket_mut().add_membership(RTNLGRP_IPV6_IFADDR)?;

    // Take a single baseline snapshot and publish it. We do not signal merely
    // because the monitor started: the ddns process reads the baseline on its
    // first tick, so the delivery state is modelled as already in sync with it.
    let baseline = read_proc_if_inet6()?;
    write_if_inet6(&output_path, &baseline)?;
    let selected = select_from_proc_content(&baseline, interface_filter.as_deref());
    // Track the last selected usable global address separately from the
    // delivery state (what the file holds and what DDNS has been told).
    let mut observed = selected;
    let mut published = selected;
    let mut signalled = selected;

    let mut sigterm = signal::unix::signal(signal::unix::SignalKind::terminate())?;
    let mut sigint = signal::unix::signal(signal::unix::SignalKind::interrupt())?;

    // Buffer large enough for typical netlink messages
    let mut buf = vec![0u8; 4096];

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
                let content = match read_proc_if_inet6() {
                    Ok(c) => c,
                    Err(e) => {
                        tracing::error!("Failed to read {IF_INET6_PATH}: {e}");
                        continue;
                    }
                };

                let current = select_from_proc_content(&content, interface_filter.as_deref());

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
                       20010db8000000000000000000000001 01 40 00 80 eth0";

        let result = parse_ipv6_from_proc_content(content, None);
        assert!(result.is_ok());
        let addr = result.unwrap();
        assert_eq!(addr.to_string(), "2001:db8::1");
    }

    #[test]
    fn test_parse_ipv6_from_proc_content_with_interface_filter() {
        let content = "20010db8000000000000000000000001 01 40 00 80 eth0\n\
                       20010db8000000000000000000000002 01 40 00 80 eth1";

        let result = parse_ipv6_from_proc_content(content, Some("eth1"));
        assert!(result.is_ok());
        let addr = result.unwrap();
        assert_eq!(addr.to_string(), "2001:db8::2");
    }

    #[test]
    fn test_parse_ipv6_from_proc_content_excludes_temporary() {
        // The kernel reports a temporary privacy address with flags 0x01
        // (IFA_F_TEMPORARY).
        let content = "20010db8000000000000000000000001 01 40 00 01 eth0\n\
                       20010db8000000000000000000000002 01 40 00 80 eth0";

        let result = parse_ipv6_from_proc_content(content, None);
        assert!(result.is_ok());
        let addr = result.unwrap();
        assert_eq!(addr.to_string(), "2001:db8::2");
    }

    #[test]
    fn test_parse_ipv6_from_proc_content_excludes_deprecated() {
        // The kernel reports a deprecated SLAAC address with flags 0x20
        // (IFA_F_DEPRECATED) and a usable SLAAC address with 0x00.
        // The deprecated address is listed first and must not be selected.
        let content = "20010db8000000000000000000000001 01 40 00 20 eth0\n\
                       20010db8000000000000000000000002 01 40 00 00 eth0";

        let result = parse_ipv6_from_proc_content(content, None);
        assert_eq!(result.unwrap().to_string(), "2001:db8::2");
    }

    #[test]
    fn test_parse_ipv6_from_proc_content_excludes_tentative() {
        let content = "20010db8000000000000000000000001 01 40 00 40 eth0\n\
                       20010db8000000000000000000000002 01 40 00 80 eth0";

        let result = parse_ipv6_from_proc_content(content, None);
        assert_eq!(result.unwrap().to_string(), "2001:db8::2");
    }

    #[test]
    fn test_parse_ipv6_from_proc_content_excludes_dad_failed() {
        let content = "20010db8000000000000000000000001 01 40 00 08 eth0\n\
                       20010db8000000000000000000000002 01 40 00 80 eth0";

        let result = parse_ipv6_from_proc_content(content, None);
        assert_eq!(result.unwrap().to_string(), "2001:db8::2");
    }

    #[test]
    fn test_parse_ipv6_from_proc_content_excludes_deprecated_flag_combinations() {
        // 0xa0 is IFA_F_DEPRECATED | IFA_F_PERMANENT.
        let content = "20010db8000000000000000000000001 01 40 00 a0 eth0\n\
                       20010db8000000000000000000000002 01 40 00 80 eth0";

        let result = parse_ipv6_from_proc_content(content, None);
        assert_eq!(result.unwrap().to_string(), "2001:db8::2");
    }

    #[test]
    fn test_parse_ipv6_from_proc_content_excludes_non_global() {
        let content = "20010db8000000000000000000000001 01 40 20 80 eth0\n\
                       20010db8000000000000000000000002 01 40 00 80 eth0";

        let result = parse_ipv6_from_proc_content(content, None);
        assert!(result.is_ok());
        let addr = result.unwrap();
        assert_eq!(addr.to_string(), "2001:db8::2");
    }

    #[test]
    fn test_parse_ipv6_from_proc_content_no_valid_address() {
        let content = "fe80000000000000020c29fffe123456 02 40 20 80 eth0\n\
                       20010db8000000000000000000000001 01 40 20 80 eth0";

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
        let content = "20010db8000000000000000000000001 01 40 00 20 eth0\n\
                       20010db8000000000000000000000002 01 40 00 40 eth0\n\
                       20010db8000000000000000000000003 01 40 00 08 eth0";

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
                       20010db8000000000000000000000001 01 40 00 80 eth0";

        let result = parse_ipv6_from_proc_content(content, None);
        assert!(result.is_ok());
        let addr = result.unwrap();
        assert_eq!(addr.to_string(), "2001:db8::1");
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
        let content = "20010db8000000000000000000000001 01 40 00 80 eth0";

        let result = parse_ipv6_from_proc_content(content, Some("eth1"));
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("No usable global IPv6 address found on interface eth1")
        );
    }
}
