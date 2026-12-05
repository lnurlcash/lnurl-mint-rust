//! Shared state: the settings read at startup, the store and the node.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use crate::{db::NoteStore, ln::Ln};
use anyhow::{Result, bail};
use lnurlcash_core::{
    fees::{MintFee, apply_mint_fee},
    spend::spend_domain_of,
};

/// Everything the HTTP handlers, the admin API and background tasks share.
#[derive(Debug, Clone)]
pub struct AppState {
    pub settings: Arc<Settings>,
    pub store: Arc<NoteStore>,
    pub ln: Arc<Ln>,
    /// Payment hashes with a melt attempt live in this process, refcounted.
    /// Reconciliation leaves these alone: the node can report a payment
    /// unknown simply because the send has not reached it yet.
    pub in_flight_melts: Arc<Mutex<HashMap<String, usize>>>,
}

impl AppState {
    pub fn new(settings: Settings, store: Arc<NoteStore>, ln: Ln) -> Self {
        AppState {
            settings: Arc::new(settings),
            store,
            ln: Arc::new(ln),
            in_flight_melts: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

/// Everything configurable about the mint, with lnurl-mint's defaults.
#[derive(Debug, Clone)]
pub struct Settings {
    /// Public base URL of the mint (scheme and host, optional port and path).
    pub base_url: String,
    /// A Tor hidden service base URL, used instead of `base_url` for requests
    /// arriving on its host.
    pub onion_url: Option<String>,
    /// The mint's own Lightning Address local part (`_` always works too).
    pub username: String,
    pub min_sendable_msat: u64,
    pub max_sendable_msat: u64,
    pub base_fee_msat: u64,
    pub fee_ppm: u64,
    /// LUD-26's address fee: what registering a username costs, in msat.
    /// 0 is free.
    pub address_fee_msat: u64,
    /// Floor on a freshly minted note's value, net of the mint fee.
    pub min_mint_msat: u64,
    pub max_k1s: usize,
    /// Refuse mints and splits: holders can still rotate, merge and melt.
    pub sunset_mint: bool,
    pub sunset_date: Option<String>,
    pub verify_enabled: bool,
    pub username_registration_enabled: bool,
    pub nip05_enabled: bool,
    pub title: String,
    pub description: String,
}

pub fn hostname(url: &str) -> Option<String> {
    url::Url::parse(url)
        .ok()?
        .host_str()
        .map(|h| h.trim_matches(['[', ']']).to_ascii_lowercase())
}

impl Settings {
    pub fn validate(&self) -> Result<()> {
        if hostname(&self.base_url).is_none() {
            bail!("BASE_URL {:?} has no hostname", self.base_url);
        }
        if let Some(onion) = &self.onion_url {
            if hostname(onion).is_none() {
                bail!("ONION_URL {onion:?} has no hostname");
            }
        }
        if self.min_sendable_msat == 0 || self.min_sendable_msat > self.max_sendable_msat {
            bail!("MIN_SENDABLE_MSAT must be in [1, MAX_SENDABLE_MSAT]");
        }
        // LUD-25: a wallet reads any other base fee as unknown
        if !self.base_fee_msat.is_multiple_of(1000) {
            bail!("BASE_FEE_MSAT must be whole satoshis (a multiple of 1000)");
        }
        if self.fee_ppm > 100_000 {
            bail!("FEE_PPM is capped at 100000 (10%)");
        }
        if self.max_k1s == 0 {
            bail!("MAX_K1S must be at least 1");
        }
        if !crate::mint::valid_username(&self.username) && self.username != "_" {
            bail!("USERNAME {:?} is not a valid username", self.username);
        }
        Ok(())
    }

    /// The base URL to hand out for a request that arrived on `request_host`:
    /// the onion URL for a Tor visitor, `base_url` otherwise. Never the Host
    /// header itself, which anyone can spoof.
    pub fn public_base_url(&self, request_host: Option<&str>) -> String {
        if let (Some(onion), Some(host)) = (&self.onion_url, request_host) {
            let host = host.split(':').next().unwrap_or(host).to_ascii_lowercase();
            if hostname(onion).as_deref() == Some(host.as_str()) {
                return onion.trim_end_matches('/').to_string();
            }
        }
        self.base_url.trim_end_matches('/').to_string()
    }

    pub fn public_base_url_and_host(&self, request_host: Option<&str>) -> (String, String) {
        let base = self.public_base_url(request_host);
        let host = hostname(&base).unwrap_or_default();
        (base, host)
    }

    /// Every host this mint answers on: the domains a spend may be bound to,
    /// in LUD-25's form (lowercase, A-label, no port or trailing dot).
    pub fn spend_domains(&self) -> Vec<String> {
        let mut hosts = vec![];
        for url in std::iter::once(&self.base_url).chain(self.onion_url.as_ref()) {
            if let Some(h) = spend_domain_of(url) {
                if !hosts.contains(&h) {
                    hosts.push(h);
                }
            }
        }
        hosts
    }

    /// What a mint of `amount_msat` credits (LUD-25): `amount - base -
    /// floor(amount * ppm / 1e6)`, rounded down to whole satoshis, the same
    /// formula a wallet estimates with.
    pub fn mint_credit_msat(&self, amount_msat: u64) -> u64 {
        apply_mint_fee(
            amount_msat,
            MintFee {
                base_fee_msat: self.base_fee_msat,
                fee_ppm: self.fee_ppm,
                address_fee_msat: None,
            },
        )
    }

    /// What a mint of `amount_msat` withholds: the fee, and the rounding.
    pub fn mint_fee_msat(&self, amount_msat: u64) -> u64 {
        amount_msat - self.mint_credit_msat(amount_msat)
    }

    /// The smallest amount worth advertising: one whose net clears `min_mint_msat`.
    pub fn min_sendable(&self) -> u64 {
        let mut amount = self.min_sendable_msat.max(self.min_mint_msat);
        // terminates: the fee is capped at 10% plus a constant
        while self.mint_credit_msat(amount) < self.min_mint_msat {
            amount += 1000;
        }
        amount
    }

    /// The largest value a freshly minted note can have.
    pub fn max_mintable(&self) -> u64 {
        self.max_sendable_msat
            .saturating_sub(self.mint_fee_msat(self.max_sendable_msat))
    }

    /// Routing budget for melting a note worth `amount_msat`: the mint fee it
    /// paid, never under 0.5% or 5 sat.
    pub fn melt_fee_limit_msat(&self, amount_msat: u64) -> u64 {
        (amount_msat / 200)
            .max(5000)
            .max(self.mint_fee_msat(amount_msat))
    }

    pub fn has_fee(&self) -> bool {
        self.base_fee_msat != 0 || self.fee_ppm != 0
    }

    /// The address fee a registration is charged: none while registration
    /// is disabled.
    pub fn address_fee(&self) -> u64 {
        if self.username_registration_enabled {
            self.address_fee_msat
        } else {
            0
        }
    }

    /// LUD-25's `Mint fees: <base>,<ppm>`, with LUD-26's address fee as a
    /// third value where `with_address_fee` (the mint's own payRequest).
    /// `None` when there is nothing to announce.
    pub fn fees_entry(&self, with_address_fee: bool) -> Option<String> {
        let address_fee = if with_address_fee {
            self.address_fee()
        } else {
            0
        };
        if address_fee != 0 {
            Some(format!(
                "Mint fees: {},{},{address_fee}",
                self.base_fee_msat, self.fee_ppm
            ))
        } else if self.has_fee() {
            Some(format!(
                "Mint fees: {},{}",
                self.base_fee_msat, self.fee_ppm
            ))
        } else {
            None
        }
    }
}

#[cfg(test)]
pub fn test_settings() -> Settings {
    Settings {
        base_url: "https://mint.example".into(),
        onion_url: Some("http://abc.onion".into()),
        username: "mint".into(),
        min_sendable_msat: 10_000,
        max_sendable_msat: 1_000_000_000,
        base_fee_msat: 1000,
        fee_ppm: 2000,
        address_fee_msat: 0,
        min_mint_msat: 10_000,
        max_k1s: 100,
        sunset_mint: false,
        sunset_date: None,
        verify_enabled: true,
        username_registration_enabled: true,
        nip05_enabled: true,
        title: "lnurl-mint".into(),
        description: "".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credits_round_down_to_a_sat() {
        let mut s = test_settings();
        // 1_000_000 - 1000 - 0.2% of 1_000_000 = 997_000
        assert_eq!(s.mint_credit_msat(1_000_000), 997_000);
        assert_eq!(s.mint_fee_msat(1_000_000), 3000);
        // 10_500 - 1000 - 21 = 9479 -> 9000
        assert_eq!(s.mint_credit_msat(10_500), 9000);
        // 1_001_500 - 1000 - 2003 = 998_497 -> 998_000: the old fee, rounded
        // up on its own, credited 998_000 too, but not at every amount
        assert_eq!(s.mint_credit_msat(1_001_500), 998_000);
        // 10_000_999 - 1000 - 20_001 = 9_979_998 -> 9_979_000, where the
        // fee rounded up alone (22_000) left a credit that is not whole sats
        assert_eq!(s.mint_credit_msat(10_000_999), 9_979_000);
        assert!(s.mint_credit_msat(s.min_sendable()) >= s.min_mint_msat);
        // fee-free still credits whole satoshis
        (s.base_fee_msat, s.fee_ppm) = (0, 0);
        assert_eq!(s.mint_credit_msat(10_999), 10_000);
    }

    #[test]
    fn the_base_fee_is_whole_satoshis() {
        let mut s = test_settings();
        assert!(s.validate().is_ok());
        s.base_fee_msat = 1500;
        assert!(s.validate().is_err());
    }

    #[test]
    fn the_address_fee_is_a_third_mint_fees_value() {
        let mut s = test_settings();
        assert_eq!(s.fees_entry(true).as_deref(), Some("Mint fees: 1000,2000"));
        s.address_fee_msat = 21_000;
        assert_eq!(
            s.fees_entry(true).as_deref(),
            Some("Mint fees: 1000,2000,21000")
        );
        assert_eq!(s.fees_entry(false).as_deref(), Some("Mint fees: 1000,2000"));
        // an address fee alone is still announced
        (s.base_fee_msat, s.fee_ppm) = (0, 0);
        assert_eq!(s.fees_entry(true).as_deref(), Some("Mint fees: 0,0,21000"));
        assert_eq!(s.fees_entry(false), None);
        // registration disabled: nothing to charge for
        s.username_registration_enabled = false;
        assert_eq!(s.address_fee(), 0);
        assert_eq!(s.fees_entry(true), None);
    }

    #[test]
    fn domains_and_onion_base() {
        let s = test_settings();
        assert_eq!(s.spend_domains(), vec!["mint.example", "abc.onion"]);
        assert_eq!(s.public_base_url(Some("abc.onion")), "http://abc.onion");
        assert_eq!(
            s.public_base_url(Some("evil.example")),
            "https://mint.example"
        );
        // LUD-25's domain: A-label, without port or trailing dot
        let s = Settings {
            base_url: "https://Mïnt.Example.:8443/path".into(),
            onion_url: None,
            ..test_settings()
        };
        assert_eq!(s.spend_domains(), vec!["xn--mnt-zma.example"]);
    }
}
