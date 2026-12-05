//! Shared state: the settings read at startup, the store and the node.

use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
};

use crate::{db::NoteStore, ln::Ln};
use anyhow::{Result, bail};
use lnurlcash_core::{
    fees::{MIN_NOTE_MSAT, MintFee, apply_mint_fee, gross_up_for_mint_fee},
    spend::spend_domain_of,
};
use serde_json::{Value, json};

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
    /// The keys after each registered share's next index, by the `cx1` on
    /// file: the index they were derived from, and the `hex(Q)`s. A mint
    /// `comment` naming one is refused (LUD-26).
    pub share_keys: Arc<Mutex<HashMap<String, ShareKeys>>>,
}

/// A share's lookahead keys: the next index they start at, and their `hex(Q)`.
pub type ShareKeys = (u32, HashSet<String>);

impl AppState {
    pub fn new(settings: Settings, store: Arc<NoteStore>, ln: Ln) -> Self {
        AppState {
            settings: Arc::new(settings),
            store,
            ln: Arc::new(ln),
            in_flight_melts: Arc::new(Mutex::new(HashMap::new())),
            share_keys: Arc::new(Mutex::new(HashMap::new())),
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

    /// The fees this mint advertises, as lnurlcash-core reads them.
    pub fn mint_fee(&self) -> MintFee {
        MintFee {
            base_fee_msat: self.base_fee_msat,
            fee_ppm: self.fee_ppm,
        }
    }

    /// LUD-25's `lnurlcash.fees`, the same on the mint payRequest, every
    /// Lightning Address and every note's withdrawRequest. A free mint says
    /// so with zeros: the object is never left out.
    pub fn fees_json(&self) -> Value {
        json!({"base_msat": self.base_fee_msat, "ppm": self.fee_ppm})
    }

    /// What a mint of `amount_msat` credits, and what its invoice quotes
    /// (LUD-25): `amount - base - floor(amount * ppm / 1e6)` in whole msat,
    /// the same formula a wallet estimates with.
    pub fn mint_credit_msat(&self, amount_msat: u64) -> u64 {
        apply_mint_fee(amount_msat, self.mint_fee())
    }

    /// What a mint of `amount_msat` withholds.
    pub fn mint_fee_msat(&self, amount_msat: u64) -> u64 {
        amount_msat - self.mint_credit_msat(amount_msat)
    }

    /// The smallest amount worth advertising: one whose credit clears
    /// `min_mint_msat`, and LUD-25's 1000 msat floor.
    pub fn min_sendable(&self) -> u64 {
        let floor = self.min_mint_msat.max(MIN_NOTE_MSAT);
        self.min_sendable_msat
            .max(gross_up_for_mint_fee(floor, self.mint_fee()))
    }

    /// The largest value a freshly minted note can have.
    pub fn max_mintable(&self) -> u64 {
        self.mint_credit_msat(self.max_sendable_msat)
    }

    /// Routing budget for melting a note worth `amount_msat`: never under
    /// LUD-25's `floor(value * ppm / 1e6)`, and generous beyond it (0.5%,
    /// at least 5 sat, or what a mint of that value withholds), since a
    /// melt that fails for want of budget only restores the note.
    pub fn melt_fee_limit_msat(&self, amount_msat: u64) -> u64 {
        (amount_msat / 200)
            .max(5000)
            .max(self.mint_fee_msat(amount_msat))
    }

    pub fn has_fee(&self) -> bool {
        self.base_fee_msat != 0 || self.fee_ppm != 0
    }

    /// The address fee a registration is charged: none while registration
    /// is disabled. LUD-26 advertises it nowhere: the registration's `pr`
    /// is the quote.
    pub fn address_fee(&self) -> u64 {
        if self.username_registration_enabled {
            self.address_fee_msat
        } else {
            0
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
    fn credits_are_whole_msat() {
        let mut s = test_settings();
        // 1_000_000 - 1000 - 0.2% of 1_000_000 = 997_000
        assert_eq!(s.mint_credit_msat(1_000_000), 997_000);
        assert_eq!(s.mint_fee_msat(1_000_000), 3000);
        // 10_500 - 1000 - 21 = 9479: no longer rounded to a sat (luds 67fbf61)
        assert_eq!(s.mint_credit_msat(10_500), 9479);
        assert_eq!(s.mint_credit_msat(10_000_999), 9_979_998);
        assert!(s.mint_credit_msat(s.min_sendable()) >= s.min_mint_msat);
        (s.base_fee_msat, s.fee_ppm) = (0, 0);
        assert_eq!(s.mint_credit_msat(10_999), 10_999);
        // the credit floor holds with no configured minimum
        s.min_mint_msat = 0;
        s.min_sendable_msat = 1;
        s.base_fee_msat = 1500;
        assert_eq!(s.min_sendable(), 2500);
    }

    #[test]
    fn fees_are_one_object() {
        let mut s = test_settings();
        assert_eq!(s.fees_json(), json!({"base_msat": 1000, "ppm": 2000}));
        // a msat base fee is fine now (luds 67fbf61)
        s.base_fee_msat = 1500;
        assert!(s.validate().is_ok());
        (s.base_fee_msat, s.fee_ppm) = (0, 0);
        assert_eq!(s.fees_json(), json!({"base_msat": 0, "ppm": 0}));
        s.address_fee_msat = 21_000;
        assert_eq!(s.address_fee(), 21_000);
        s.username_registration_enabled = false;
        assert_eq!(s.address_fee(), 0);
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
