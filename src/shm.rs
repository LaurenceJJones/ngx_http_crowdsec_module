//! Shared memory implementation for CrowdSec decisions
//!
//! This module provides a high-performance shared memory store that is accessible across all
//! NGINX worker processes. It uses:
//! - Hash table with open addressing for O(1) IP lookups
//! - CIDR/range support via netmask-based lookup (like the Lua bouncer)
//! - Clock-based LRU eviction when capacity is reached
//! - Dynamic capacity based on configured SHM size

use crate::log::cycle_log;
use crate::types::Decision;
use ngx::ffi::{
    NGX_OK, ngx_atomic_t, ngx_int_t, ngx_rwlock_rlock, ngx_rwlock_unlock, ngx_rwlock_wlock,
    ngx_shm_zone_t, ngx_slab_alloc_locked, ngx_slab_pool_t, ngx_str_t,
};
use ngx::ngx_string;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicPtr, AtomicU64, AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

struct WriteLock(*mut ngx_atomic_t);

impl WriteLock {
    unsafe fn acquire(lock: *mut ngx_atomic_t) -> Self {
        unsafe {
            ngx_rwlock_wlock(lock);
        }
        Self(lock)
    }
}

impl Drop for WriteLock {
    fn drop(&mut self) {
        unsafe {
            ngx_rwlock_unlock(self.0);
        }
    }
}

pub(crate) fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Maximum number of unique scenarios (most deployments have <100)
const MAX_SCENARIOS: usize = 256;

/// Maximum length of a scenario string
pub const MAX_SCENARIO_LEN: usize = 127;

/// Magic at the start of [`ShmData`] (`b"CsD1"`).
const SHM_MAGIC: u32 = u32::from_le_bytes(*b"CsD1");

/// Increment when `ShmData` / `ShmHashEntry` / string table layout changes incompatibly.
/// Reload reuses the zone pointer only when this matches; otherwise require a full restart.
const SHM_LAYOUT_VERSION: u32 = 4;

const METRICS_MAGIC: u32 = u32::from_le_bytes(*b"CsM1");
const METRICS_LAYOUT_VERSION: u32 = 2;

/// Percentage of SHM to use for entries (rest is overhead)
const USABLE_MEMORY_PERCENT: usize = 70;

/// Minimum hash table capacity
const MIN_CAPACITY: u32 = 1024;

/// Empty hash slot marker
const HASH_EMPTY: u32 = 0;

/// Tombstone marker for deleted entries
const HASH_TOMBSTONE: u32 = 1;

/// Flag bits in the flags field
const FLAG_TOMBSTONE: u8 = 0b0000_0001;
const FLAG_IS_CIDR: u8 = 0b0000_0100;

/// Decision types from CrowdSec
/// These are used both as enum values and as bitmask values
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionType {
    /// Ban - block the request entirely (highest priority)
    Ban = 1,
    /// Captcha - require captcha verification
    Captcha = 2,
    /// Unknown - fallback for future/unsupported types
    Unknown = 255,
}

/// Bitmask constants for decision types
/// Multiple decisions can be active for the same IP
pub const DECISION_BIT_BAN: u8 = 0b0000_0001;
pub const DECISION_BIT_CAPTCHA: u8 = 0b0000_0010;

impl DecisionType {
    pub fn from_str(s: &str) -> Self {
        if s.eq_ignore_ascii_case("ban") {
            DecisionType::Ban
        } else if s.eq_ignore_ascii_case("captcha") {
            DecisionType::Captcha
        } else {
            DecisionType::Unknown
        }
    }

    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => DecisionType::Ban,
            2 => DecisionType::Captcha,
            _ => DecisionType::Unknown,
        }
    }

    /// Convert decision type to its bitmask value
    pub fn to_bit(self) -> u8 {
        match self {
            DecisionType::Ban => DECISION_BIT_BAN,
            DecisionType::Captcha => DECISION_BIT_CAPTCHA,
            DecisionType::Unknown => 0,
        }
    }

    /// Get the highest priority decision type from a bitmask
    /// Priority: Ban > Captcha
    pub fn from_bitmask(bits: u8) -> Self {
        if bits & DECISION_BIT_BAN != 0 {
            DecisionType::Ban
        } else if bits & DECISION_BIT_CAPTCHA != 0 {
            DecisionType::Captcha
        } else {
            DecisionType::Unknown
        }
    }
}

/// Origin of the decision
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Origin {
    /// CrowdSec agent detection
    Crowdsec = 1,
    /// Manual via cscli or cscli-import
    Cscli = 2,
    /// Central API (CAPI)
    Capi = 3,
    /// Web console
    Console = 4,
    /// Blocklists
    Lists = 5,
    /// AppSec WAF (not stored in the decision cache; ban-page / metrics only)
    Appsec = 6,
    /// Unknown origin
    Unknown = 255,
}

impl Origin {
    pub fn from_str(s: &str) -> Self {
        if s.eq_ignore_ascii_case("crowdsec") {
            Origin::Crowdsec
        } else if s.eq_ignore_ascii_case("cscli") || s.eq_ignore_ascii_case("cscli-import") {
            Origin::Cscli
        } else if s.eq_ignore_ascii_case("capi") {
            Origin::Capi
        } else if s.eq_ignore_ascii_case("console") {
            Origin::Console
        } else if s.eq_ignore_ascii_case("lists") {
            Origin::Lists
        } else if s.eq_ignore_ascii_case("appsec") {
            Origin::Appsec
        } else {
            Origin::Unknown
        }
    }

    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Origin::Crowdsec,
            2 => Origin::Cscli,
            3 => Origin::Capi,
            4 => Origin::Console,
            5 => Origin::Lists,
            6 => Origin::Appsec,
            _ => Origin::Unknown,
        }
    }

    /// Short label for logs and ban templates (`{{origin}}`).
    pub fn as_str(self) -> &'static str {
        match self {
            Origin::Crowdsec => "crowdsec",
            Origin::Cscli => "cscli",
            Origin::Capi => "capi",
            Origin::Console => "console",
            Origin::Lists => "lists",
            Origin::Appsec => "appsec",
            Origin::Unknown => "unknown",
        }
    }

    /// Label for LAPI usage-metrics (`origin` label), matching LAPI/Lua casing.
    pub fn metrics_label(self) -> &'static str {
        match self {
            Origin::Capi => "CAPI",
            other => other.as_str(),
        }
    }
}

/// Scenario entry stored in the scenario table
/// Each unique scenario is stored once and referenced by ID
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ShmScenario {
    /// Length of the scenario string (0 = empty slot)
    pub len: u8,
    /// Scenario string data (null-terminated for convenience)
    pub data: [u8; MAX_SCENARIO_LEN],
}

impl ShmScenario {
    pub const fn empty() -> Self {
        Self {
            len: 0,
            data: [0; MAX_SCENARIO_LEN],
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn matches(&self, scenario: &str) -> bool {
        if self.len as usize != scenario.len() {
            return false;
        }
        &self.data[..self.len as usize] == scenario.as_bytes()
    }

    pub fn from_str(scenario: &str) -> Self {
        let mut entry = Self::empty();
        let bytes = scenario.as_bytes();
        let len = bytes.len().min(MAX_SCENARIO_LEN);
        entry.len = len as u8;
        entry.data[..len].copy_from_slice(&bytes[..len]);
        entry
    }

    pub fn as_str(&self) -> &str {
        if self.len == 0 {
            return "";
        }
        std::str::from_utf8(&self.data[..self.len as usize]).unwrap_or("")
    }
}

/// Hash table entry for IP decisions
/// Stores both individual IPs and CIDR ranges in the same table
/// Supports multiple decision types per IP via bitmask
/// Size: 56 bytes (includes independent remediation deadlines).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ShmHashEntry {
    /// Cached hash value (0 = empty, 1 = tombstone, >1 = valid)
    pub hash: u32,
    /// Address family: 4 for IPv4, 6 for IPv6
    pub family: u8,
    /// Decision types bitmask (bit0=ban, bit1=captcha, bit2=throttle)
    /// Multiple types can be active simultaneously
    pub decision_types: u8,
    /// Origin of the decision (most recent)
    pub origin: u8,
    /// Flags: bit 0 = tombstone, bit 2 = is_cidr
    pub flags: u8,
    /// CIDR prefix length (32 for IPv4 single IP, 128 for IPv6 single IP)
    pub prefix_len: u8,
    /// Padding for alignment
    pub _pad: [u8; 3],
    /// IP address bytes (network address for CIDR)
    pub addr: [u8; 16],
    /// Independent ban/captcha deadlines; zero means no expiry.
    pub expires: crate::expiry::DecisionExpiry,
    /// Scenario ID (index into scenario table), 0 = no scenario
    pub scenario_id: u16,
}

impl ShmHashEntry {
    pub const fn empty() -> Self {
        Self {
            hash: HASH_EMPTY,
            family: 0,
            decision_types: 0,
            origin: 0,
            flags: 0,
            prefix_len: 0,
            _pad: [0; 3],
            addr: [0; 16],
            expires: crate::expiry::DecisionExpiry::empty(),
            scenario_id: 0,
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.hash == HASH_EMPTY
    }

    #[inline]
    pub fn is_tombstone(&self) -> bool {
        self.hash == HASH_TOMBSTONE || (self.flags & FLAG_TOMBSTONE) != 0
    }

    #[inline]
    pub fn is_vacant(&self) -> bool {
        self.is_empty() || self.is_tombstone()
    }

    #[inline]
    pub fn is_cidr(&self) -> bool {
        (self.flags & FLAG_IS_CIDR) != 0
    }

    #[inline]
    pub fn mark_tombstone(&mut self) {
        self.hash = HASH_TOMBSTONE;
        self.flags |= FLAG_TOMBSTONE;
        self.decision_types = 0;
    }

    /// Check if this entry has any active decision types
    #[inline]
    pub fn has_decisions(&self) -> bool {
        self.decision_types != 0
    }

    /// Add a decision type to the bitmask
    #[inline]
    pub fn add_decision_type(&mut self, dt: DecisionType) {
        self.decision_types |= dt.to_bit();
    }

    /// Remove a decision type from the bitmask
    #[inline]
    pub fn remove_decision_type(&mut self, dt: DecisionType) {
        self.decision_types &= !dt.to_bit();
        self.expires.clear_bit(dt.to_bit());
    }

    /// Drop expired bits so the slot can be tombstoned or reused.
    #[inline]
    pub fn prune_expired(&mut self, now: i64) {
        self.decision_types = self.expires.prune_inactive(self.decision_types, now);
    }

    /// Check if a specific decision type is active
    #[inline]
    pub fn has_decision_type(&self, dt: DecisionType) -> bool {
        self.decision_types & dt.to_bit() != 0
    }

    /// Check if this entry matches an exact IP (not CIDR)
    pub fn matches_ip(&self, ip: &IpAddr) -> bool {
        if self.is_vacant() {
            return false;
        }
        match ip {
            IpAddr::V4(v4) => self.family == 4 && !self.is_cidr() && self.addr[..4] == v4.octets(),
            IpAddr::V6(v6) => self.family == 6 && !self.is_cidr() && self.addr == v6.octets(),
        }
    }

    /// Check if this entry matches a CIDR key (network + prefix)
    pub fn matches_cidr(&self, family: u8, prefix_len: u8, network: &[u8]) -> bool {
        if self.is_vacant() || !self.is_cidr() {
            return false;
        }
        if self.family != family || self.prefix_len != prefix_len {
            return false;
        }
        let len = if family == 4 { 4 } else { 16 };
        self.addr[..len] == network[..len]
    }

    /// Get the highest priority decision type from the bitmask
    pub fn decision_type(&self) -> DecisionType {
        DecisionType::from_bitmask(self.decision_types)
    }

    /// Get the raw decision types bitmask
    pub fn decision_types_mask(&self) -> u8 {
        self.decision_types
    }

    pub fn origin(&self) -> Origin {
        Origin::from_u8(self.origin)
    }

    pub fn decision_type_at(&self, now: i64) -> DecisionType {
        DecisionType::from_bitmask(self.expires.active_mask(self.decision_types, now))
    }

    pub fn is_expired_at(&self, now: i64) -> bool {
        self.expires.active_mask(self.decision_types, now) == 0
    }
}

/// Shared memory data header
#[repr(C)]
pub struct ShmData {
    pub magic: u32,
    pub layout_version: u32,
    /// Read-write lock for synchronization
    pub lock: ngx_atomic_t,
    /// Atomic flag for poller election (0 = no poller, pid of poller worker)
    pub poller_pid: ngx_atomic_t,
    /// Number of active entries (individual IPs + CIDRs)
    pub count: u32,
    /// Hash table capacity (number of slots)
    pub capacity: u32,
    /// Number of scenarios in the table
    pub scenario_count: u16,
    /// Version counter (incremented on updates)
    pub version: u64,
    /// Clock hand for LRU eviction
    pub clock_hand: u32,
    /// Number of evictions performed (for monitoring)
    pub eviction_count: u32,
    /// Byte offset from this header to the hash table entries.
    entries_offset: usize,
    /// Byte offset from this header to the scenario table.
    scenarios_offset: usize,
    /// Prefix lengths that have been seen. Stale bits are harmless and avoid
    /// maintaining counters on the update path.
    cidr_prefixes: [u64; 3],
}

/// Global pointer to the `crowdsec_decisions` shared memory zone (set when requested/finalized).
static SHM_ZONE: AtomicPtr<ngx_shm_zone_t> = AtomicPtr::new(ptr::null_mut());

/// Lifecycle state for the `crowdsec_decisions` zone (nginx-acme `SharedZone` pattern).
///
/// NGINX may invoke a zone's `init` callback before `postconfiguration` finishes replacing
/// the placeholder. The dummy init marks the zone `Ready` without touching slab data.
///
/// `crowdsec_metrics` and `crowdsec_usage_metrics` are fixed-size auxiliary zones initialized
/// only from `postconfiguration`; they keep the direct init path to limit refactor scope.
#[derive(Clone, Debug, Default)]
pub enum DecisionsSharedZone {
    #[default]
    Unset,
    Configured(usize),
    Requested(*mut ngx_shm_zone_t, usize),
    Ready(*mut ngx_shm_zone_t, usize),
}

impl DecisionsSharedZone {
    pub fn configure(&mut self, size: usize) -> Result<(), ()> {
        match self {
            Self::Unset => {
                *self = Self::Configured(size);
                Ok(())
            }
            Self::Configured(existing) if *existing == size => Ok(()),
            Self::Configured(_) => Err(()),
            Self::Requested(_, existing) | Self::Ready(_, existing) if *existing == size => Ok(()),
            Self::Requested(_, _) | Self::Ready(_, _) => Err(()),
        }
    }

    /// Register the zone with a dummy init (safe if NGINX inits before postconfiguration).
    ///
    /// # Safety
    /// Valid `ngx_conf_t` from NGINX configuration parsing.
    pub unsafe fn request(
        &mut self,
        cf: *mut ngx::ffi::ngx_conf_t,
    ) -> Result<*mut ngx_shm_zone_t, ()> {
        unsafe {
            match self {
                Self::Configured(size) => {
                    let zone_size = *size;
                    let self_ptr = self as *mut Self;
                    let name: ngx_str_t = ngx_string!("crowdsec_decisions");
                    let shm_zone = ngx::ffi::ngx_shared_memory_add(
                        cf,
                        &name as *const _ as *mut _,
                        zone_size,
                        &raw const crate::ngx_http_crowdsec_module as *mut _,
                    );
                    if shm_zone.is_null() {
                        return Err(());
                    }
                    (*shm_zone).init = Some(decisions_shm_dummy_init);
                    (*shm_zone).data = self_ptr.cast();
                    *self_ptr = Self::Requested(shm_zone, zone_size);
                    Ok(shm_zone)
                }
                Self::Requested(zone, _) | Self::Ready(zone, _) => Ok(*zone),
                Self::Unset => Err(()),
            }
        }
    }

    /// Replace the dummy init with the real allocator and detach config state from `data`.
    ///
    /// # Safety
    /// `shm_zone` must be the pointer returned by [`Self::request`].
    pub unsafe fn finalize(&self, shm_zone: *mut ngx_shm_zone_t) {
        unsafe {
            (*shm_zone).init = Some(decisions_shm_zone_init);
            (*shm_zone).data = ptr::null_mut();
            // noreuse stays 0: reload reuses the mapping when magic/layout_version match.
            SHM_ZONE.store(shm_zone, Ordering::SeqCst);
        }
    }
}

/// Request the decisions zone during directive parsing (before postconfiguration).
///
/// # Safety
/// Valid `ngx_conf_t` from NGINX configuration parsing.
pub unsafe fn decisions_zone_early_request(
    cf: *mut ngx::ffi::ngx_conf_t,
    zone_state: &mut DecisionsSharedZone,
    size: usize,
) -> Result<(), ()> {
    unsafe {
        zone_state.configure(size)?;
        zone_state.request(cf)?;
        Ok(())
    }
}

/// Prometheus-style counters in a tiny separate zone (does not change `ShmData` layout).
#[repr(C)]
pub struct MetricsShm {
    pub magic: u32,
    pub layout_version: u32,
    pub http_lookups: AtomicU64,
    pub http_bans: AtomicU64,
    pub http_captcha: AtomicU64,
    pub http_bypass: AtomicU64,
    pub lapi_poll_ok: AtomicU64,
    pub lapi_poll_err: AtomicU64,
    /// Unix seconds when the stream poller last completed a successful LAPI poll (`0` = never).
    pub lapi_last_success_unix_secs: AtomicU64,
    pub appsec_requests: AtomicU64,
    pub appsec_blocks: AtomicU64,
    pub appsec_errors: AtomicU64,
}

static METRICS_SHM_ZONE: AtomicPtr<ngx_shm_zone_t> = AtomicPtr::new(ptr::null_mut());

/// Local cache of whether this worker is the poller (avoid repeated shm access)
static IS_POLLER: AtomicBool = AtomicBool::new(false);

/// FNV-1a hash function for IP addresses
/// Returns hash value >= 2 (0 and 1 are reserved for empty/tombstone)
#[inline]
fn hash_ip(ip: &IpAddr) -> u32 {
    const FNV_OFFSET: u32 = 2166136261;
    const FNV_PRIME: u32 = 16777619;

    let mut hash = FNV_OFFSET;

    match ip {
        IpAddr::V4(v4) => {
            hash ^= 4u32; // family marker
            for byte in v4.octets() {
                hash ^= byte as u32;
                hash = hash.wrapping_mul(FNV_PRIME);
            }
        }
        IpAddr::V6(v6) => {
            hash ^= 6u32; // family marker
            for byte in v6.octets() {
                hash ^= byte as u32;
                hash = hash.wrapping_mul(FNV_PRIME);
            }
        }
    }

    // Ensure hash is >= 2 (0 = empty, 1 = tombstone)
    if hash < 2 { hash + 2 } else { hash }
}

/// Hash function for CIDR entries (network address + prefix length)
#[inline]
fn hash_cidr(family: u8, prefix_len: u8, network: &[u8]) -> u32 {
    const FNV_OFFSET: u32 = 2166136261;
    const FNV_PRIME: u32 = 16777619;

    let mut hash = FNV_OFFSET;

    // Include family and prefix in hash
    hash ^= family as u32;
    hash = hash.wrapping_mul(FNV_PRIME);
    hash ^= prefix_len as u32;
    hash = hash.wrapping_mul(FNV_PRIME);

    // Hash network bytes (callers must pass a slice long enough for `family`)
    let len = if family == 4 { 4 } else { 16 };
    for i in 0..len {
        hash ^= u32::from(*network.get(i).unwrap_or(&0));
        hash = hash.wrapping_mul(FNV_PRIME);
    }

    if hash < 2 { hash + 2 } else { hash }
}

/// Apply netmask to IPv4 address, returning network address
#[inline]
fn apply_ipv4_mask(addr: &[u8; 4], prefix_len: u8) -> [u8; 4] {
    if prefix_len == 0 {
        return [0; 4];
    }
    if prefix_len >= 32 {
        return *addr;
    }

    let mask = !((1u32 << (32 - prefix_len)) - 1);
    let ip = u32::from_be_bytes(*addr);
    let network = ip & mask;
    network.to_be_bytes()
}

/// Apply netmask to IPv6 address, returning network address
#[inline]
fn apply_ipv6_mask(addr: &[u8; 16], prefix_len: u8) -> [u8; 16] {
    if prefix_len == 0 {
        return [0; 16];
    }
    if prefix_len >= 128 {
        return *addr;
    }

    let mut result = [0u8; 16];
    let full_bytes = (prefix_len / 8) as usize;
    let remaining_bits = prefix_len % 8;

    // Copy full bytes
    result[..full_bytes].copy_from_slice(&addr[..full_bytes]);

    // Handle partial byte
    if remaining_bits > 0 && full_bytes < 16 {
        let mask = !((1u8 << (8 - remaining_bits)) - 1);
        result[full_bytes] = addr[full_bytes] & mask;
    }

    result
}

/// Configure, request, and finalize the `crowdsec_decisions` shared zone.
///
/// Called from postconfiguration after all directives are parsed.
///
/// # Safety
/// Must be called with valid NGINX configuration context.
pub unsafe fn init_decisions_zone(
    cf: *mut ngx::ffi::ngx_conf_t,
    zone_state: &mut DecisionsSharedZone,
    size: usize,
) -> Result<(), ()> {
    unsafe {
        zone_state.configure(size)?;
        let shm_zone = zone_state.request(cf)?;
        zone_state.finalize(shm_zone);
        Ok(())
    }
}

unsafe extern "C" fn decisions_shm_dummy_init(
    shm_zone: *mut ngx_shm_zone_t,
    _data: *mut std::ffi::c_void,
) -> ngx_int_t {
    unsafe {
        let zone_state = match (*shm_zone).data.cast::<DecisionsSharedZone>().as_mut() {
            Some(state) => state,
            None => return ngx::ffi::NGX_ERROR as ngx_int_t,
        };
        let size = match zone_state {
            DecisionsSharedZone::Requested(_, size) => *size,
            DecisionsSharedZone::Ready(_, size) => *size,
            _ => return ngx::ffi::NGX_ERROR as ngx_int_t,
        };
        *zone_state = DecisionsSharedZone::Ready(shm_zone, size);
        SHM_ZONE.store(shm_zone, Ordering::SeqCst);
        NGX_OK as ngx_int_t
    }
}

/// True if `data` points to a [`ShmData`] header written by this module layout.
#[inline]
unsafe fn decision_shm_layout_matches(data: *mut std::ffi::c_void) -> bool {
    unsafe {
        let hdr = data.cast::<ShmData>();
        (*hdr).magic == SHM_MAGIC && (*hdr).layout_version == SHM_LAYOUT_VERSION
    }
}

/// Shared memory zone initialization callback for `crowdsec_decisions`.
/// Called by NGINX after the zone is allocated.
unsafe extern "C" fn decisions_shm_zone_init(
    shm_zone: *mut ngx_shm_zone_t,
    data: *mut std::ffi::c_void,
) -> ngx_int_t {
    unsafe {
        if !data.is_null() {
            if decision_shm_layout_matches(data) {
                // Old workers can still hold read locks. Only the next poller recovers a dead writer.
                (*shm_zone).data = data;
                return NGX_OK as ngx_int_t;
            }
            crowdsec_error!(
                cycle_log(),
                "crowdsec: decision shared memory is incompatible with this module (layout changed). \
                 Perform a full nginx restart after upgrading the module, not only `reload`."
            );
            return ngx::ffi::NGX_ERROR as ngx_int_t;
        }

        let shpool = (*shm_zone).shm.addr as *mut ngx_slab_pool_t;
        if shpool.is_null() {
            return ngx::ffi::NGX_ERROR as ngx_int_t;
        }

        // Calculate capacity based on zone size
        let entry_size = std::mem::size_of::<ShmHashEntry>();
        let scenario_size = std::mem::size_of::<ShmScenario>();
        let header_size = std::mem::size_of::<ShmData>();

        // Reserve memory for header and scenario string table
        let string_table_bytes = scenario_size * MAX_SCENARIOS;
        let fixed_overhead = header_size + string_table_bytes;

        // Use remaining memory for hash table (with safety margin for slab allocator overhead)
        let available_for_entries =
            (*shm_zone).shm.size.saturating_sub(fixed_overhead) * USABLE_MEMORY_PERCENT / 100;

        // Capacity is simply how many entries fit in available memory
        let capacity = (available_for_entries / entry_size).max(MIN_CAPACITY as usize) as u32;

        crowdsec_notice!(
            cycle_log(),
            "crowdsec: initializing shared memory - zone size: {} bytes, hash capacity: {} entries",
            (*shm_zone).shm.size,
            capacity
        );

        // Allocate header
        let header_ptr = ngx_slab_alloc_locked(shpool, header_size);
        if header_ptr.is_null() {
            crowdsec_error!(cycle_log(), "crowdsec: failed to allocate SHM header");
            return ngx::ffi::NGX_ERROR as ngx_int_t;
        }

        // Allocate hash table
        let entries_size = entry_size * capacity as usize;
        let entries_ptr = ngx_slab_alloc_locked(shpool, entries_size);
        if entries_ptr.is_null() {
            crowdsec_error!(
                cycle_log(),
                "crowdsec: failed to allocate SHM hash table ({} bytes)",
                entries_size
            );
            return ngx::ffi::NGX_ERROR as ngx_int_t;
        }

        // Allocate scenario table
        let scenarios_size = scenario_size * MAX_SCENARIOS;
        let scenarios_ptr = ngx_slab_alloc_locked(shpool, scenarios_size);
        if scenarios_ptr.is_null() {
            crowdsec_error!(
                cycle_log(),
                "crowdsec: failed to allocate SHM scenario table"
            );
            return ngx::ffi::NGX_ERROR as ngx_int_t;
        }

        // Initialize the data structure
        let shm_data = header_ptr as *mut ShmData;
        (*shm_data).magic = SHM_MAGIC;
        (*shm_data).layout_version = SHM_LAYOUT_VERSION;
        (*shm_data).lock = 0;
        (*shm_data).poller_pid = 0;
        (*shm_data).count = 0;
        (*shm_data).capacity = capacity;
        (*shm_data).scenario_count = 0;
        (*shm_data).version = 0;
        (*shm_data).clock_hand = 0;
        (*shm_data).eviction_count = 0;
        (*shm_data).entries_offset = (entries_ptr as usize).wrapping_sub(header_ptr as usize);
        (*shm_data).scenarios_offset = (scenarios_ptr as usize).wrapping_sub(header_ptr as usize);
        (*shm_data).cidr_prefixes = [0; 3];

        // Zero out entries and scenario table
        ptr::write_bytes(entries_ptr as *mut ShmHashEntry, 0, capacity as usize);
        ptr::write_bytes(scenarios_ptr as *mut ShmScenario, 0, MAX_SCENARIOS);

        (*shm_zone).data = header_ptr;

        NGX_OK as ngx_int_t
    }
}

/// Get the shared memory data pointer
fn get_shm_data() -> Option<*mut ShmData> {
    let zone = SHM_ZONE.load(Ordering::SeqCst);
    if zone.is_null() {
        return None;
    }
    unsafe {
        let data = (*zone).data as *mut ShmData;
        if data.is_null() { None } else { Some(data) }
    }
}

/// Get entries array from shared memory data
#[inline]
unsafe fn get_entries(shm_data: *mut ShmData) -> *mut ShmHashEntry {
    unsafe { (shm_data as usize).wrapping_add((*shm_data).entries_offset) as *mut ShmHashEntry }
}

/// Get scenarios array from shared memory data
#[inline]
unsafe fn get_scenarios(shm_data: *mut ShmData) -> *mut ShmScenario {
    unsafe { (shm_data as usize).wrapping_add((*shm_data).scenarios_offset) as *mut ShmScenario }
}

#[inline]
unsafe fn prefix_is_present(shm_data: *mut ShmData, prefix: u8) -> bool {
    unsafe {
        let prefix = prefix as usize;
        if prefix / 64 >= (*shm_data).cidr_prefixes.len() {
            return false;
        }
        ((*shm_data).cidr_prefixes[prefix / 64] & (1u64 << (prefix % 64))) != 0
    }
}

/// Get scenario string by ID
/// Returns None if ID is invalid or 0
pub fn get_scenario(scenario_id: u16) -> Option<String> {
    if scenario_id == 0 {
        return None;
    }

    let shm_data = get_shm_data()?;

    unsafe {
        ngx_rwlock_rlock(&mut (*shm_data).lock);

        let result = if (scenario_id as usize) <= (*shm_data).scenario_count as usize {
            let scenarios = get_scenarios(shm_data);
            let entry = &*scenarios.add(scenario_id as usize - 1);
            Some(entry.as_str().to_string())
        } else {
            None
        };

        ngx_rwlock_unlock(&mut (*shm_data).lock);
        result
    }
}

/// Result of looking up an IP in shared memory
pub struct LookupResult {
    pub found: bool,
    pub decision_type: DecisionType,
    pub origin: Origin,
    pub scenario_id: u16,
}

impl LookupResult {
    /// Synthetic ban for AppSec (no LAPI scenario; `{{origin}}` is `appsec`).
    pub fn appsec_ban() -> Self {
        Self {
            found: true,
            decision_type: DecisionType::Ban,
            origin: Origin::Appsec,
            scenario_id: 0,
        }
    }
}

/// Find entry by hash using linear probing
/// Returns (slot_index, found) where found indicates if the entry matches
#[inline]
unsafe fn find_slot_ip(
    entries: *mut ShmHashEntry,
    capacity: u32,
    hash: u32,
    ip: &IpAddr,
) -> (u32, bool) {
    unsafe {
        let mut idx = hash % capacity;
        let start_idx = idx;

        loop {
            let entry = &*entries.add(idx as usize);

            if entry.is_empty() {
                // Empty slot - entry not found
                return (idx, false);
            }

            if !entry.is_tombstone() && entry.hash == hash && entry.matches_ip(ip) {
                // Found matching entry
                return (idx, true);
            }

            // Linear probe to next slot
            idx = (idx + 1) % capacity;
            if idx == start_idx {
                // Wrapped around - table is full
                return (idx, false);
            }
        }
    }
}

/// Find entry by CIDR key using linear probing
#[inline]
unsafe fn find_slot_cidr(
    entries: *mut ShmHashEntry,
    capacity: u32,
    hash: u32,
    family: u8,
    prefix_len: u8,
    network: &[u8],
) -> (u32, bool) {
    unsafe {
        let mut idx = hash % capacity;
        let start_idx = idx;

        loop {
            let entry = &*entries.add(idx as usize);

            if entry.is_empty() {
                return (idx, false);
            }

            if !entry.is_tombstone()
                && entry.hash == hash
                && entry.matches_cidr(family, prefix_len, network)
            {
                return (idx, true);
            }

            idx = (idx + 1) % capacity;
            if idx == start_idx {
                return (idx, false);
            }
        }
    }
}

/// Check if an IP has a decision and return details
/// This performs a hierarchical lookup:
/// 1. Check exact IP match first (O(1) hash lookup)
/// 2. Then check CIDR ranges from most specific to least specific
pub fn lookup_ip(ip: &IpAddr) -> LookupResult {
    let shm_data = match get_shm_data() {
        Some(data) => data,
        None => {
            return LookupResult {
                found: false,
                decision_type: DecisionType::Unknown,
                origin: Origin::Unknown,
                scenario_id: 0,
            };
        }
    };

    unsafe {
        ngx_rwlock_rlock(&mut (*shm_data).lock);

        let entries = get_entries(shm_data);
        let capacity = (*shm_data).capacity;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);

        // 1. Check exact IP match first
        let hash = hash_ip(ip);
        let (idx, found) = find_slot_ip(entries, capacity, hash, ip);

        if found {
            let entry = &*entries.add(idx as usize);
            if !entry.is_expired_at(now) {
                let result = LookupResult {
                    found: true,
                    decision_type: entry.decision_type_at(now),
                    origin: entry.origin(),
                    scenario_id: entry.scenario_id,
                };
                ngx_rwlock_unlock(&mut (*shm_data).lock);
                return result;
            }
        }

        // 2. Check CIDR ranges from most specific to least specific
        let result = match ip {
            IpAddr::V4(v4) => lookup_cidr_v4(shm_data, entries, capacity, &v4.octets(), now),
            IpAddr::V6(v6) => lookup_cidr_v6(shm_data, entries, capacity, &v6.octets(), now),
        };

        ngx_rwlock_unlock(&mut (*shm_data).lock);
        result
    }
}

/// Lookup IPv4 address in CIDR entries (most specific to least specific)
/// Must be called with read lock held
unsafe fn lookup_cidr_v4(
    shm_data: *mut ShmData,
    entries: *mut ShmHashEntry,
    capacity: u32,
    addr: &[u8; 4],
    now: i64,
) -> LookupResult {
    unsafe {
        for prefix_len in (0..=32).rev() {
            if !prefix_is_present(shm_data, prefix_len) {
                continue;
            }
            let network = apply_ipv4_mask(addr, prefix_len);
            let hash = hash_cidr(4, prefix_len, &network);
            let (idx, found) = find_slot_cidr(entries, capacity, hash, 4, prefix_len, &network);

            if found {
                let entry = &*entries.add(idx as usize);
                if !entry.is_expired_at(now) {
                    return LookupResult {
                        found: true,
                        decision_type: entry.decision_type_at(now),
                        origin: entry.origin(),
                        scenario_id: entry.scenario_id,
                    };
                }
            }
        }

        LookupResult {
            found: false,
            decision_type: DecisionType::Unknown,
            origin: Origin::Unknown,
            scenario_id: 0,
        }
    }
}

/// Lookup IPv6 address in CIDR entries (most specific to least specific)
/// Must be called with read lock held
unsafe fn lookup_cidr_v6(
    shm_data: *mut ShmData,
    entries: *mut ShmHashEntry,
    capacity: u32,
    addr: &[u8; 16],
    now: i64,
) -> LookupResult {
    unsafe {
        for prefix_len in (0..=128).rev() {
            if !prefix_is_present(shm_data, prefix_len) {
                continue;
            }
            let network = apply_ipv6_mask(addr, prefix_len);
            let hash = hash_cidr(6, prefix_len, &network);
            let (idx, found) = find_slot_cidr(entries, capacity, hash, 6, prefix_len, &network);

            if found {
                let entry = &*entries.add(idx as usize);
                if !entry.is_expired_at(now) {
                    return LookupResult {
                        found: true,
                        decision_type: entry.decision_type_at(now),
                        origin: entry.origin(),
                        scenario_id: entry.scenario_id,
                    };
                }
            }
        }

        LookupResult {
            found: false,
            decision_type: DecisionType::Unknown,
            origin: Origin::Unknown,
            scenario_id: 0,
        }
    }
}

#[derive(PartialEq)]
enum DecisionId {
    Lapi(i64),
    Uuid(String),
    // Older streams without IDs can only distinguish types at the same address.
    Anonymous(String),
}

impl DecisionId {
    fn from_decision(decision: &Decision) -> Self {
        if let Some(id) = decision.id.filter(|id| *id > 0) {
            Self::Lapi(id)
        } else if let Some(uuid) = decision.uuid.as_ref().filter(|s| !s.is_empty()) {
            Self::Uuid(uuid.clone())
        } else {
            Self::Anonymous(decision.decision_type.to_ascii_lowercase())
        }
    }
}

struct ActiveDecision {
    id: DecisionId,
    kind: DecisionType,
    expires: i64,
    origin: Origin,
    scenario_id: u16,
}

/// Only the elected poller owns identities. Workers read one aggregate per IP or range.
pub(crate) struct DecisionTable {
    entries: Vec<ShmHashEntry>,
    decisions: Vec<Vec<ActiveDecision>>,
    scenarios: Vec<ShmScenario>,
    changed: Vec<usize>,
    prefixes: [u64; 3],
    count: u32,
    clock_hand: usize,
    evictions: u32,
}

impl DecisionTable {
    fn empty(capacity: usize) -> Self {
        Self {
            entries: vec![ShmHashEntry::empty(); capacity],
            decisions: (0..capacity).map(|_| Vec::new()).collect(),
            scenarios: Vec::with_capacity(MAX_SCENARIOS),
            changed: Vec::new(),
            prefixes: [0; 3],
            count: 0,
            clock_hand: 0,
            evictions: 0,
        }
    }

    pub(crate) fn from_zone() -> Option<Self> {
        let data = get_shm_data()?;
        unsafe {
            let mut table = Self::empty((*data).capacity as usize);
            // Keep IDs stable for requests that already looked up a scenario.
            let _lock = WriteLock::acquire(&raw mut (*data).lock);
            table
                .scenarios
                .extend_from_slice(std::slice::from_raw_parts(
                    get_scenarios(data),
                    (*data).scenario_count as usize,
                ));
            Some(table)
        }
    }

    fn scenario_id(&mut self, scenario: &str) -> u16 {
        if let Some(index) = self.scenarios.iter().position(|s| s.matches(scenario)) {
            return (index + 1) as u16;
        }
        if self.scenarios.len() == MAX_SCENARIOS {
            return 0;
        }
        self.scenarios.push(ShmScenario::from_str(scenario));
        self.scenarios.len() as u16
    }

    /// Resolve the address once for both additions and removals.
    fn key(value: &str) -> Option<ShmHashEntry> {
        let mut entry = ShmHashEntry::empty();
        if let Ok(ip) = value.parse::<IpAddr>() {
            let ip = crate::realip::canonicalize_ip(ip);
            entry.hash = hash_ip(&ip);
            match ip {
                IpAddr::V4(v4) => {
                    entry.family = 4;
                    entry.prefix_len = 32;
                    entry.addr[..4].copy_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    entry.family = 6;
                    entry.prefix_len = 128;
                    entry.addr = v6.octets();
                }
            }
        } else {
            let (network, family, prefix_len) = parse_cidr(value)?;
            entry.hash = hash_cidr(family, prefix_len, &network);
            entry.family = family;
            entry.prefix_len = prefix_len;
            entry.addr = network;
            entry.flags = FLAG_IS_CIDR;
        }
        Some(entry)
    }

    /// Probe past tombstones before reusing the first vacant slot.
    fn slot(&self, key: &ShmHashEntry) -> (Option<usize>, bool) {
        let start = key.hash as usize % self.entries.len();
        let mut vacant = None;
        for i in (start..self.entries.len()).chain(0..start) {
            let row = &self.entries[i];
            if row.is_vacant() {
                vacant.get_or_insert(i);
                if row.is_empty() {
                    break;
                }
            } else if row.hash == key.hash
                && row.family == key.family
                && row.prefix_len == key.prefix_len
                && row.flags == key.flags
                && row.addr == key.addr
            {
                return (Some(i), true);
            }
        }
        (vacant, false)
    }

    fn evict(&mut self, now: i64) -> usize {
        let i = (self.clock_hand..self.entries.len())
            .chain(0..self.clock_hand)
            .find(|&i| self.entries[i].is_expired_at(now))
            .unwrap_or(self.clock_hand);
        self.clock_hand = (i + 1) % self.entries.len();
        self.evictions = self.evictions.saturating_add(1);
        self.decisions[i] = Vec::new();
        self.count -= 1;
        i
    }

    /// None removes an identity, Some(0) keeps an unlimited deadline.
    pub(crate) fn update(
        &mut self,
        value: &str,
        decision: &Decision,
        kind: DecisionType,
        expires: Option<i64>,
        now: i64,
    ) -> Result<(), ()> {
        let mut entry = Self::key(value).ok_or(())?;
        let (slot, found) = self.slot(&entry);
        if !found && expires.is_none() {
            return Ok(());
        }

        let i = slot.unwrap_or_else(|| self.evict(now));
        let id = DecisionId::from_decision(decision);
        // Without an ID a shorter duplicate must not shorten another ban.
        if let (DecisionId::Anonymous(_), Some(end)) = (&id, expires) {
            if self.decisions[i]
                .iter()
                .any(|d| d.id == id && (d.expires == 0 || (end != 0 && d.expires >= end)))
            {
                return Ok(());
            }
        }
        self.decisions[i].retain(|d| d.id != id && (d.expires == 0 || d.expires > now));

        if let Some(expires) = expires {
            let scenario_id = decision
                .scenario
                .as_deref()
                .map_or(0, |s| self.scenario_id(s));
            let records = &mut self.decisions[i];
            if records.capacity() == 0 {
                records.reserve_exact(1);
            }
            records.push(ActiveDecision {
                id,
                kind,
                expires,
                origin: decision
                    .origin
                    .as_deref()
                    .map_or(Origin::Unknown, Origin::from_str),
                scenario_id,
            });
            if !found {
                self.count += 1;
            }
            if entry.is_cidr() {
                let prefix = entry.prefix_len as usize;
                self.prefixes[prefix / 64] |= 1u64 << (prefix % 64);
            }
        }

        if self.decisions[i].is_empty() {
            entry.mark_tombstone();
            self.decisions[i] = Vec::new();
            self.count -= 1;
        } else {
            for d in &self.decisions[i] {
                let bit = d.kind.to_bit();
                entry.expires.merge(entry.decision_types, bit, d.expires);
                entry.decision_types |= bit;
                if entry.decision_type() == d.kind {
                    entry.origin = d.origin as u8;
                    entry.scenario_id = d.scenario_id;
                }
            }
        }

        self.entries[i] = entry;
        if self.changed.len() < self.entries.len() {
            self.changed.push(i);
        }
        Ok(())
    }

    /// Publish only a fully prepared snapshot or delta. Readers hold the same zone lock.
    pub(crate) fn publish(&mut self, startup: bool) -> Result<(), ()> {
        if !startup && self.changed.is_empty() {
            return Ok(());
        }
        let data = get_shm_data().ok_or(())?;
        unsafe {
            if (*data).capacity as usize != self.entries.len() {
                return Err(());
            }
            let _lock = WriteLock::acquire(&raw mut (*data).lock);
            let entries = get_entries(data);
            if startup || self.changed.len() == self.entries.len() {
                ptr::copy_nonoverlapping(self.entries.as_ptr(), entries, self.entries.len());
            } else {
                for &i in &self.changed {
                    *entries.add(i) = self.entries[i];
                }
            }
            if self.scenarios.len() > (*data).scenario_count as usize {
                ptr::copy_nonoverlapping(
                    self.scenarios.as_ptr(),
                    get_scenarios(data),
                    self.scenarios.len(),
                );
                (*data).scenario_count = self.scenarios.len() as u16;
            }
            (*data).cidr_prefixes = self.prefixes;
            (*data).count = self.count;
            (*data).clock_hand = self.clock_hand as u32;
            (*data).eviction_count = (*data).eviction_count.saturating_add(self.evictions);
            (*data).version = (*data).version.wrapping_add(1);
        }
        self.evictions = 0;
        self.changed.clear();
        Ok(())
    }
}

/// Count non-expired cache rows grouped by origin, scenario, and IP family.
pub fn count_active_decisions_by_origin() -> Vec<(Origin, u16, u8, u64)> {
    use std::collections::HashMap;

    let shm_data = match get_shm_data() {
        Some(data) => data,
        None => return Vec::new(),
    };

    let mut counts: HashMap<(Origin, u16, u8), u64> = HashMap::new();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    unsafe {
        ngx_rwlock_rlock(&mut (*shm_data).lock);
        let entries = get_entries(shm_data);
        let capacity = (*shm_data).capacity;

        for idx in 0..capacity as usize {
            let entry = &*entries.add(idx);
            if entry.is_vacant() || !entry.has_decisions() || entry.is_expired_at(now) {
                continue;
            }
            let key = (entry.origin(), entry.scenario_id, entry.family);
            *counts.entry(key).or_insert(0) += 1;
        }

        ngx_rwlock_unlock(&mut (*shm_data).lock);
    }

    counts
        .into_iter()
        .map(|((origin, scenario_id, family), count)| (origin, scenario_id, family, count))
        .collect()
}

/// Count of non-expired hash slots (active decisions). Occupancy is [`get_count`].
pub fn get_active_count() -> u32 {
    let shm_data = match get_shm_data() {
        Some(data) => data,
        None => return 0,
    };

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    unsafe {
        ngx_rwlock_rlock(&mut (*shm_data).lock);
        let entries = get_entries(shm_data);
        let capacity = (*shm_data).capacity;
        let mut n = 0u32;
        for idx in 0..capacity as usize {
            let entry = &*entries.add(idx);
            if !entry.is_vacant() && entry.has_decisions() && !entry.is_expired_at(now) {
                n += 1;
            }
        }
        ngx_rwlock_unlock(&mut (*shm_data).lock);
        n
    }
}

/// Get current count of hash slots in use (IPs + CIDRs, including expired).
pub fn get_count() -> u32 {
    let shm_data = match get_shm_data() {
        Some(data) => data,
        None => return 0,
    };

    unsafe {
        ngx_rwlock_rlock(&mut (*shm_data).lock);
        let count = (*shm_data).count;
        ngx_rwlock_unlock(&mut (*shm_data).lock);
        count
    }
}

/// Get eviction count (for monitoring)
pub fn get_eviction_count() -> u32 {
    let shm_data = match get_shm_data() {
        Some(data) => data,
        None => return 0,
    };

    unsafe {
        ngx_rwlock_rlock(&mut (*shm_data).lock);
        let count = (*shm_data).eviction_count;
        ngx_rwlock_unlock(&mut (*shm_data).lock);
        count
    }
}

/// Try to claim the poller role for this worker process
/// Returns true if this worker successfully became the poller
pub fn try_become_poller() -> bool {
    let shm_data = match get_shm_data() {
        Some(data) => data,
        None => return false,
    };

    let claimed = unsafe {
        claim_poller(
            AtomicIsize::from_ptr((&raw mut (*shm_data).poller_pid).cast()),
            AtomicUsize::from_ptr((&raw mut (*shm_data).lock).cast()),
            std::process::id() as isize,
        )
    };
    if claimed {
        IS_POLLER.store(true, Ordering::SeqCst);
    }
    claimed
}

fn claim_poller(owner: &AtomicIsize, lock: &AtomicUsize, pid: isize) -> bool {
    let previous = owner.load(Ordering::SeqCst);
    if previous == pid {
        return true;
    }
    if previous != 0 && process_alive(previous as i32) {
        return false;
    }
    // Claim directly so another worker cannot start writing before recovery finishes.
    if owner
        .compare_exchange(previous, pid, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return false;
    }
    if previous != 0 {
        // NGINX uses all ones for a writer. Every other value counts live readers.
        let _ = lock.compare_exchange(usize::MAX, 0, Ordering::SeqCst, Ordering::SeqCst);
    }
    true
}

fn process_alive(pid: i32) -> bool {
    if pid <= 0 {
        return false;
    }
    unsafe {
        libc::kill(pid, 0) == 0
            || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
}

/// Check if this worker is the designated poller
pub fn is_poller() -> bool {
    IS_POLLER.load(Ordering::SeqCst)
}

/// Release this worker's poller claim without clearing a newer worker's claim.
pub fn release_poller() {
    let shm_data = match get_shm_data() {
        Some(data) => data,
        None => return,
    };

    let my_pid = std::process::id() as isize;
    unsafe {
        let poller_atomic = AtomicIsize::from_ptr((&raw mut (*shm_data).poller_pid).cast());
        let _ = poller_atomic.compare_exchange(my_pid, 0, Ordering::SeqCst, Ordering::SeqCst);
    }
    IS_POLLER.store(false, Ordering::SeqCst);
}

/// Parse a CIDR string like "192.168.1.0/24" or "2001:db8::/32"
/// Returns (network_bytes, family, prefix_len)
pub fn parse_cidr(cidr: &str) -> Option<([u8; 16], u8, u8)> {
    let (addr_s, prefix_s) = cidr.split_once('/')?;
    let prefix_len: u8 = prefix_s.parse().ok()?;

    // Try IPv4 first
    if let Ok(v4) = addr_s.parse::<Ipv4Addr>() {
        if prefix_len > 32 {
            return None;
        }
        let network = apply_ipv4_mask(&v4.octets(), prefix_len);
        let mut addr = [0u8; 16];
        addr[..4].copy_from_slice(&network);
        return Some((addr, 4, prefix_len));
    }

    // Try IPv6
    if let Ok(v6) = addr_s.parse::<Ipv6Addr>() {
        if prefix_len > 128 {
            return None;
        }
        let network = apply_ipv6_mask(&v6.octets(), prefix_len);
        return Some((network, 6, prefix_len));
    }

    None
}

fn get_metrics_shm() -> Option<*mut MetricsShm> {
    let zone = METRICS_SHM_ZONE.load(Ordering::SeqCst);
    if zone.is_null() {
        return None;
    }
    unsafe {
        let data = (*zone).data.cast::<MetricsShm>();
        if data.is_null() { None } else { Some(data) }
    }
}

/// Fixed size for the metrics zone. Must exceed one OS page plus the slab pool
/// header; a 4KB zone leaves zero allocatable pages on typical 4096-byte pages.
const METRICS_SHM_SIZE: usize = 8192;

/// Second shared zone for counters (fixed size; safe across `ShmData` upgrades).
///
/// # Safety
/// Valid `ngx_conf_t` from NGINX configuration.
pub unsafe fn init_metrics_shm_zone(cf: *mut ngx::ffi::ngx_conf_t) -> Result<(), ()> {
    unsafe {
        let name: ngx_str_t = ngx_string!("crowdsec_metrics");
        let shm_zone = ngx::ffi::ngx_shared_memory_add(
            cf,
            &name as *const _ as *mut _,
            METRICS_SHM_SIZE,
            &raw const crate::ngx_http_crowdsec_module as *mut _,
        );
        if shm_zone.is_null() {
            return Err(());
        }
        (*shm_zone).init = Some(metrics_zone_init);
        (*shm_zone).data = ptr::null_mut();
        METRICS_SHM_ZONE.store(shm_zone, Ordering::SeqCst);
    }
    Ok(())
}

unsafe extern "C" fn metrics_zone_init(
    shm_zone: *mut ngx_shm_zone_t,
    data: *mut std::ffi::c_void,
) -> ngx_int_t {
    unsafe {
        if !data.is_null() {
            let old = data.cast::<MetricsShm>();
            if (*old).magic == METRICS_MAGIC && (*old).layout_version == METRICS_LAYOUT_VERSION {
                (*shm_zone).data = data;
                return NGX_OK as ngx_int_t;
            }
            crowdsec_error!(
                cycle_log(),
                "crowdsec: metrics shared memory is incompatible with this module. \
                 Perform a full nginx restart after upgrading, not only `reload`."
            );
            return ngx::ffi::NGX_ERROR as ngx_int_t;
        }

        let shpool = (*shm_zone).shm.addr as *mut ngx_slab_pool_t;
        if shpool.is_null() {
            return ngx::ffi::NGX_ERROR as ngx_int_t;
        }

        let sz = std::mem::size_of::<MetricsShm>();
        let p = ngx_slab_alloc_locked(shpool, sz);
        if p.is_null() {
            crowdsec_warn!(
                cycle_log(),
                "crowdsec: warning: failed to allocate metrics SHM; counters disabled"
            );
            return NGX_OK as ngx_int_t;
        }

        ptr::write(
            p.cast::<MetricsShm>(),
            MetricsShm {
                magic: METRICS_MAGIC,
                layout_version: METRICS_LAYOUT_VERSION,
                http_lookups: AtomicU64::new(0),
                http_bans: AtomicU64::new(0),
                http_captcha: AtomicU64::new(0),
                http_bypass: AtomicU64::new(0),
                lapi_poll_ok: AtomicU64::new(0),
                lapi_poll_err: AtomicU64::new(0),
                lapi_last_success_unix_secs: AtomicU64::new(0),
                appsec_requests: AtomicU64::new(0),
                appsec_blocks: AtomicU64::new(0),
                appsec_errors: AtomicU64::new(0),
            },
        );

        (*shm_zone).data = p;
    }
    NGX_OK as ngx_int_t
}

fn metrics_add(counter: impl FnOnce(&MetricsShm) -> &AtomicU64) {
    let Some(p) = get_metrics_shm() else {
        return;
    };
    unsafe {
        counter(&*p).fetch_add(1, Ordering::Relaxed);
    }
}

#[inline]
pub fn metrics_inc_http_lookup() {
    metrics_add(|m| &m.http_lookups);
}

#[inline]
pub fn metrics_inc_http_ban() {
    metrics_add(|m| &m.http_bans);
}

#[inline]
pub fn metrics_inc_http_captcha() {
    metrics_add(|m| &m.http_captcha);
}

#[inline]
pub fn metrics_inc_http_bypass() {
    metrics_add(|m| &m.http_bypass);
}

#[inline]
pub fn metrics_inc_lapi_poll_ok() {
    let Some(p) = get_metrics_shm() else {
        return;
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    unsafe {
        (*p).lapi_poll_ok.fetch_add(1, Ordering::Relaxed);
        (*p).lapi_last_success_unix_secs
            .store(now, Ordering::Relaxed);
    }
}

#[inline]
pub fn metrics_inc_lapi_poll_err() {
    metrics_add(|m| &m.lapi_poll_err);
}

#[inline]
pub fn metrics_inc_appsec_request() {
    metrics_add(|m| &m.appsec_requests);
}

#[inline]
pub fn metrics_inc_appsec_block() {
    metrics_add(|m| &m.appsec_blocks);
}

#[inline]
pub fn metrics_inc_appsec_error() {
    metrics_add(|m| &m.appsec_errors);
}

/// Snapshot for Prometheus exposition (best-effort relaxed reads).
#[derive(Clone, Copy, Debug)]
pub struct MetricsSnapshot {
    pub http_lookups: u64,
    pub http_bans: u64,
    pub http_captcha: u64,
    pub http_bypass: u64,
    pub lapi_poll_ok: u64,
    pub lapi_poll_err: u64,
    pub lapi_last_ok_unix: u64,
    pub cache_entries: u32,
    pub cache_evictions: u32,
    pub appsec_requests: u64,
    pub appsec_blocks: u64,
    pub appsec_errors: u64,
}

pub fn metrics_prometheus_snapshot() -> MetricsSnapshot {
    let cache_entries = get_active_count();
    let cache_evictions = get_eviction_count();
    let Some(p) = get_metrics_shm() else {
        return MetricsSnapshot {
            http_lookups: 0,
            http_bans: 0,
            http_captcha: 0,
            http_bypass: 0,
            lapi_poll_ok: 0,
            lapi_poll_err: 0,
            lapi_last_ok_unix: 0,
            cache_entries,
            cache_evictions,
            appsec_requests: 0,
            appsec_blocks: 0,
            appsec_errors: 0,
        };
    };
    unsafe {
        MetricsSnapshot {
            http_lookups: (*p).http_lookups.load(Ordering::Relaxed),
            http_bans: (*p).http_bans.load(Ordering::Relaxed),
            http_captcha: (*p).http_captcha.load(Ordering::Relaxed),
            http_bypass: (*p).http_bypass.load(Ordering::Relaxed),
            lapi_poll_ok: (*p).lapi_poll_ok.load(Ordering::Relaxed),
            lapi_poll_err: (*p).lapi_poll_err.load(Ordering::Relaxed),
            lapi_last_ok_unix: (*p).lapi_last_success_unix_secs.load(Ordering::Relaxed),
            cache_entries,
            cache_evictions,
            appsec_requests: (*p).appsec_requests.load(Ordering::Relaxed),
            appsec_blocks: (*p).appsec_blocks.load(Ordering::Relaxed),
            appsec_errors: (*p).appsec_errors.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reusing_a_zone_does_not_reset_active_readers() {
        unsafe {
            let mut zone: ngx_shm_zone_t = std::mem::zeroed();
            let mut data: ShmData = std::mem::zeroed();
            data.magic = SHM_MAGIC;
            data.layout_version = SHM_LAYOUT_VERSION;
            let lock = &raw mut data.lock;
            ngx_rwlock_rlock(lock);
            let old = (&raw mut data).cast();
            assert_eq!(decisions_shm_zone_init(&mut zone, old), NGX_OK as ngx_int_t);
            assert_eq!(zone.data, old);
            ngx_rwlock_unlock(lock);
            assert_eq!(data.lock, 0, "last reader must leave the zone unlocked");
        }
    }

    #[test]
    fn poller_takeover_releases_only_an_abandoned_writer() {
        let owner = AtomicIsize::new(-1);
        let lock = AtomicUsize::new(0);
        let pid = std::process::id() as isize;
        unsafe {
            ngx_rwlock_rlock(lock.as_ptr().cast());
            assert!(claim_poller(&owner, &lock, pid));
            assert_eq!(lock.load(Ordering::SeqCst), 1);
            ngx_rwlock_unlock(lock.as_ptr().cast());

            ngx_rwlock_wlock(lock.as_ptr().cast());
            assert!(!claim_poller(&owner, &lock, pid + 1));
            assert_eq!(lock.load(Ordering::SeqCst), usize::MAX);
            owner.store(-1, Ordering::SeqCst);
            assert!(claim_poller(&owner, &lock, pid));
            assert_eq!(owner.load(Ordering::SeqCst), pid);
            assert_eq!(lock.load(Ordering::SeqCst), 0);
        }
    }

    #[test]
    fn metrics_shm_layout_fits_zone() {
        assert!(
            std::mem::size_of::<MetricsShm>() + 2048 < METRICS_SHM_SIZE,
            "MetricsShm {} too large for zone {}",
            std::mem::size_of::<MetricsShm>(),
            METRICS_SHM_SIZE
        );
        assert_eq!(METRICS_LAYOUT_VERSION, 2);
    }

    #[test]
    fn origin_appsec_is_template_label_only() {
        assert_eq!(Origin::from_str("appsec"), Origin::Appsec);
        assert_eq!(Origin::from_u8(6), Origin::Appsec);
        assert_eq!(Origin::Appsec.as_str(), "appsec");
        assert_eq!(Origin::Appsec.metrics_label(), "appsec");
        let lookup = LookupResult::appsec_ban();
        assert!(lookup.found);
        assert_eq!(lookup.decision_type, DecisionType::Ban);
        assert_eq!(lookup.origin, Origin::Appsec);
        assert_eq!(lookup.scenario_id, 0);
    }

    #[test]
    fn test_hash_ip() {
        let ip1: IpAddr = "192.168.1.1".parse().unwrap();
        let ip2: IpAddr = "192.168.1.2".parse().unwrap();
        let ip3: IpAddr = "192.168.1.1".parse().unwrap();

        let h1 = hash_ip(&ip1);
        let h2 = hash_ip(&ip2);
        let h3 = hash_ip(&ip3);

        assert!(h1 >= 2);
        assert!(h2 >= 2);
        assert_eq!(h1, h3); // Same IP should have same hash
        assert_ne!(h1, h2); // Different IPs should (likely) have different hashes
    }

    #[test]
    fn test_apply_ipv4_mask() {
        let addr = [192, 168, 1, 100];

        assert_eq!(apply_ipv4_mask(&addr, 32), [192, 168, 1, 100]);
        assert_eq!(apply_ipv4_mask(&addr, 24), [192, 168, 1, 0]);
        assert_eq!(apply_ipv4_mask(&addr, 16), [192, 168, 0, 0]);
        assert_eq!(apply_ipv4_mask(&addr, 8), [192, 0, 0, 0]);
        assert_eq!(apply_ipv4_mask(&addr, 0), [0, 0, 0, 0]);
    }

    #[test]
    fn test_parse_cidr() {
        let (network, family, prefix) = parse_cidr("192.168.1.0/24").unwrap();
        assert_eq!(family, 4);
        assert_eq!(prefix, 24);
        assert_eq!(&network[..4], &[192, 168, 1, 0]);

        let (network, family, prefix) = parse_cidr("10.0.0.0/8").unwrap();
        assert_eq!(family, 4);
        assert_eq!(prefix, 8);
        assert_eq!(&network[..4], &[10, 0, 0, 0]);

        // Test IPv6
        let result = parse_cidr("2001:db8::/32");
        assert!(result.is_some());
        let (_, family, prefix) = result.unwrap();
        assert_eq!(family, 6);
        assert_eq!(prefix, 32);

        let (network, family, prefix) = parse_cidr("0.0.0.0/0").unwrap();
        assert_eq!((family, prefix), (4, 0));
        assert_eq!(&network[..4], &[0, 0, 0, 0]);

        let (_, family, prefix) = parse_cidr("2001:db8::1/128").unwrap();
        assert_eq!((family, prefix), (6, 128));
    }

    #[test]
    fn decision_key_rejects_invalid_cidrs() {
        assert!(DecisionTable::key("192.0.2.1/33").is_none());
        assert!(DecisionTable::key("2001:db8::/129").is_none());
        assert!(DecisionTable::key("not-an-ip/0").is_none());
    }

    #[test]
    fn deleting_one_ban_recomputes_the_remaining_deadlines() {
        for address in ["192.0.2.1", "192.0.2.0/24", "2001:db8::/32"] {
            let mut table = DecisionTable::empty(4);
            let mut decision: Decision =
                serde_json::from_str(r#"{"id":1,"type":"ban","origin":"cscli"}"#).unwrap();
            table
                .update(address, &decision, DecisionType::Ban, Some(200), 100)
                .unwrap();
            decision.id = Some(2);
            decision.origin = Some("crowdsec".into());
            table
                .update(address, &decision, DecisionType::Ban, Some(0), 100)
                .unwrap();
            table
                .update(address, &decision, DecisionType::Ban, None, 110)
                .unwrap();
            table
                .update(address, &decision, DecisionType::Ban, None, 110)
                .unwrap();

            let (slot, found) = table.slot(&DecisionTable::key(address).unwrap());
            assert!(found);
            let row = table.entries[slot.unwrap()];
            assert_eq!(row.decision_type_at(199), DecisionType::Ban);
            assert_eq!(row.origin(), Origin::Cscli);
            assert!(row.is_expired_at(200));
            assert_eq!(table.count, 1);
        }
    }

    #[test]
    fn uuid_and_idless_decisions_remain_independent() {
        let mut table = DecisionTable::empty(1);
        let address = "192.0.2.1";
        let mut decision: Decision = serde_json::from_str(r#"{"uuid":"a","type":"ban"}"#).unwrap();
        table
            .update(address, &decision, DecisionType::Ban, Some(150), 100)
            .unwrap();
        decision.uuid = Some("b".into());
        table
            .update(address, &decision, DecisionType::Ban, Some(170), 100)
            .unwrap();
        table
            .update(address, &decision, DecisionType::Ban, None, 100)
            .unwrap();
        decision.uuid = None;
        decision.decision_type = "captcha".into();
        table
            .update(address, &decision, DecisionType::Captcha, Some(200), 100)
            .unwrap();
        assert_eq!(table.entries[0].decision_type_at(149), DecisionType::Ban);
        assert_eq!(
            table.entries[0].decision_type_at(150),
            DecisionType::Captcha
        );
        table
            .update(address, &decision, DecisionType::Captcha, None, 160)
            .unwrap();
        assert_eq!(table.count, 0);
        assert!(table.entries[0].is_tombstone());
    }

    #[test]
    fn anonymous_overlaps_keep_the_longest_deadline() {
        let mut table = DecisionTable::empty(1);
        let decision: Decision = serde_json::from_str(r#"{"type":"ban"}"#).unwrap();
        for end in [200, 150, 180] {
            table
                .update("192.0.2.1", &decision, DecisionType::Ban, Some(end), 100)
                .unwrap();
        }
        assert_eq!(table.entries[0].expires.ban, 200);
        assert_eq!(table.decisions[0].len(), 1);
    }

    #[test]
    fn evicting_a_slot_forgets_its_identities() {
        let mut table = DecisionTable::empty(1);
        let mut decision: Decision = serde_json::from_str(r#"{"id":1,"type":"ban"}"#).unwrap();
        table
            .update("192.0.2.1", &decision, DecisionType::Ban, Some(0), 100)
            .unwrap();
        decision.id = Some(2);
        table
            .update("192.0.2.2", &decision, DecisionType::Ban, Some(110), 100)
            .unwrap();
        table
            .update("192.0.2.2", &decision, DecisionType::Ban, Some(120), 100)
            .unwrap();
        assert_eq!(table.decisions[0].len(), 1);
        assert_eq!(table.entries[0].expires.ban, 120);
        assert_eq!(table.count, 1);
        assert_eq!(table.evictions, 1);
    }

    #[test]
    fn test_expiration_uses_supplied_time() {
        let mut entry = ShmHashEntry::empty();
        entry.decision_types = DECISION_BIT_BAN | DECISION_BIT_CAPTCHA;
        entry.expires.ban = 60;
        entry.expires.captcha = 100;
        assert_eq!(entry.decision_type_at(59), DecisionType::Ban);
        assert_eq!(entry.decision_type_at(60), DecisionType::Captcha);
        assert!(!entry.is_expired_at(99));
        assert!(entry.is_expired_at(100));
        entry.expires.captcha = 0;
        assert!(!entry.is_expired_at(i64::MAX));
    }

    #[test]
    fn test_shm_entry_size() {
        // Includes one deadline per supported remediation.
        assert_eq!(std::mem::size_of::<ShmHashEntry>(), 56);
    }

    #[test]
    fn test_decision_type_bitmask() {
        // Test individual bits
        assert_eq!(DecisionType::Ban.to_bit(), DECISION_BIT_BAN);
        assert_eq!(DecisionType::Captcha.to_bit(), DECISION_BIT_CAPTCHA);
        assert_eq!(DecisionType::Unknown.to_bit(), 0);

        // Test priority: Ban > Captcha
        assert_eq!(
            DecisionType::from_bitmask(DECISION_BIT_BAN),
            DecisionType::Ban
        );
        assert_eq!(
            DecisionType::from_bitmask(DECISION_BIT_CAPTCHA),
            DecisionType::Captcha
        );

        // Combined: Ban takes priority
        let combined = DECISION_BIT_BAN | DECISION_BIT_CAPTCHA;
        assert_eq!(DecisionType::from_bitmask(combined), DecisionType::Ban);

        // Empty bitmask
        assert_eq!(DecisionType::from_bitmask(0), DecisionType::Unknown);
    }

    #[test]
    fn test_decisions_shared_zone_configure() {
        let size = 1024 * 1024;
        let mut zone = DecisionsSharedZone::Unset;
        assert!(zone.configure(size).is_ok());
        assert!(matches!(zone, DecisionsSharedZone::Configured(s) if s == size));
        assert!(zone.configure(size).is_ok());
        assert!(zone.configure(size * 2).is_err());

        let mut zone = DecisionsSharedZone::Requested(std::ptr::null_mut(), size);
        assert!(zone.configure(size).is_ok());
        assert!(zone.configure(size * 2).is_err());
    }

    #[test]
    fn test_entry_decision_types() {
        let mut entry = ShmHashEntry::empty();

        // Initially no decisions
        assert!(!entry.has_decisions());
        assert_eq!(entry.decision_type(), DecisionType::Unknown);

        // Add captcha
        entry.add_decision_type(DecisionType::Captcha);
        assert!(entry.has_decisions());
        assert!(entry.has_decision_type(DecisionType::Captcha));
        assert!(!entry.has_decision_type(DecisionType::Ban));
        assert_eq!(entry.decision_type(), DecisionType::Captcha);

        // Add ban (higher priority)
        entry.add_decision_type(DecisionType::Ban);
        assert!(entry.has_decision_type(DecisionType::Ban));
        assert!(entry.has_decision_type(DecisionType::Captcha));
        assert_eq!(entry.decision_type(), DecisionType::Ban); // Ban takes priority

        // Remove ban, captcha remains
        entry.remove_decision_type(DecisionType::Ban);
        assert!(!entry.has_decision_type(DecisionType::Ban));
        assert!(entry.has_decision_type(DecisionType::Captcha));
        assert_eq!(entry.decision_type(), DecisionType::Captcha);

        // Remove captcha, no decisions left
        entry.remove_decision_type(DecisionType::Captcha);
        assert!(!entry.has_decisions());
    }
}
