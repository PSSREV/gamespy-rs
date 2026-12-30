//! Shared internal networking and locking helpers for `gamespy-runtime`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard};

use peer_nat_core::{CanonicalAddr, CanonicalIp};

pub(crate) type IpLimiter = Arc<dyn Fn(IpAddr) -> bool + Send + Sync>;

pub(crate) fn canonical_ip(ip: IpAddr) -> IpAddr {
    ip.canonical_ip()
}

pub(crate) fn canonical_addr(address: SocketAddr) -> SocketAddr {
    address.canonical_addr()
}

pub(crate) fn ipv4_addr(ip: IpAddr) -> Option<Ipv4Addr> {
    ip.ipv4_addr()
}

pub(crate) fn ipv4_octets(ip: IpAddr) -> Option<[u8; 4]> {
    ip.ipv4_addr().map(|addr| addr.octets())
}

pub(crate) fn is_usable_ipv4(ip: Ipv4Addr) -> bool {
    ip.is_usable_client_ipv4()
}

pub(crate) fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}
