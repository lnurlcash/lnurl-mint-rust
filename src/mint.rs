//! LUD-25 and LUD-26, as lnurl-mint implements them: minting from a
//! payRequest, the informational withdrawRequest, melt, rotate, split and
//! merge at its callback, offline-verification certificates, and Lightning
//! Addresses on a registered share's `cx1`: auto-mint, internal transfer and
//! registration.
//!
//! Every function here answers in LUD-01's shape: success JSON, or a
//! [`MintError`] the HTTP layer turns into `{"status": "ERROR", "reason"}`.

use std::collections::HashSet;

use lnurlcash_core::{
    fees::MIN_NOTE_MSAT,
    protocol::{melt_bounds, swap_remainder},
    recoverable::{
        Cx1, LEGACY_PURPOSE_LIGHTNING_ADDRESS, LegacyCx1, decode_cx1, derive_note_pubkey,
        encode_cs1_with_amount, encode_cx1, encode_legacy_cx1, legacy_derive_note_pubkey,
    },
    signature::{address_proof_digest, note_signature_message_for_hash},
    spend::spend_domain_of,
};
use secp256k1::{XOnlyPublicKey, schnorr};
use serde_json::{Map, Value, json};

use crate::{
    db::{self, NoteState, StoreError, VerifyKind},
    ln::{INVOICE_EXPIRY_SECS, PayError, PayStatus},
    spend::{self, ALREADY_IN_USE, INSUFFICIENT_VALUE, PENDING, UNKNOWN_NOTE},
    state::AppState,
};

/// How many keys after a registered share's next index a mint `comment` may
/// not name: LUD-26's recovery gap limit, so nobody can hide a share's later
/// notes by naming its next keys in invoices they never pay.
const SHARE_LOOKAHEAD: u32 = 20;

/// A spend's note, as long as it holds value: LUD-25 answers the others by
/// their state. Returns its value.
fn outstanding(state: NoteState) -> MintResult<u64> {
    match state {
        NoteState::Outstanding { amount_msat, .. } => Ok(amount_msat),
        NoteState::Pending { .. } => reject(PENDING),
        NoteState::Burned { .. } => reject(ALREADY_IN_USE),
        NoteState::Unknown => reject(UNKNOWN_NOTE),
    }
}

/// Why a melt's `pr` is refused for its amount.
fn melt_amount_reason(value_msat: u64) -> String {
    let (min, max) = melt_bounds(value_msat);
    if min == max {
        format!("Invoice must be for {max} msat, or amountless.")
    } else {
        format!("Invoice must be for {min} to {max} msat, or amountless.")
    }
}

/// A swap's `p` or a mint `comment`: its `Q` must be unknown.
fn fresh(state: NoteState) -> MintResult<()> {
    match state {
        NoteState::Unknown => Ok(()),
        NoteState::Pending { .. } => reject(PENDING),
        NoteState::Outstanding { .. } | NoteState::Burned { .. } => reject(ALREADY_IN_USE),
    }
}

#[derive(Debug)]
pub enum MintError {
    /// A refusal whose reason is safe to hand back.
    Reject(String),
    /// Something broke. Its detail is logged, never sent.
    Internal(anyhow::Error),
}

pub type MintResult<T> = Result<T, MintError>;

/// Why a note can't be described or minted right now: its certificate
/// can't be signed.
const CERTIFICATES_UNAVAILABLE: &str = "Notes cannot be certified right now - try again later.";

fn reject<T>(reason: impl Into<String>) -> MintResult<T> {
    Err(MintError::Reject(reason.into()))
}

impl From<StoreError> for MintError {
    fn from(err: StoreError) -> Self {
        match err {
            StoreError::Sql(e) => MintError::Internal(e.into()),
            other => MintError::Reject(other.to_string()),
        }
    }
}

impl MintError {
    /// The reason to send. An internal error gets a reference id instead of
    /// its text, which is logged alongside it.
    pub fn reason(self) -> String {
        match self {
            MintError::Reject(reason) => reason,
            MintError::Internal(err) => {
                let reference = hex::encode(rand::random::<[u8; 4]>());
                log::warn!("[{reference}] internal error: {err:#}");
                format!("Internal error (reference: {reference}).")
            }
        }
    }
}

/// Drop `null` fields: LUD responses omit what they do not have.
fn compact(value: Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .filter(|(_, v)| !v.is_null())
                .collect::<Map<_, _>>(),
        ),
        other => other,
    }
}

/// A registrable username: a LUD-16 username, `a-z0-9-_.` only (LUD-26),
/// at most 32 characters. Never lowercased first: `Alice` is refused, not
/// registered as `alice`. `+` is never one of its characters, so
/// `<username>+<tag>` is always the tag of a registered `<username>`.
pub fn valid_username(username: &str) -> bool {
    (1..=32).contains(&username.len())
        && username
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_.-".contains(&b))
}

/// The username a Lightning Address names: lowercase, any `+<tag>` dropped,
/// since a tagged payment auto-mints into the untagged share like any other.
fn address_name(username: &str) -> String {
    let username = username.to_ascii_lowercase();
    match username.split_once('+') {
        Some((name, _)) => name.to_string(),
        None => username,
    }
}

fn decode_npub(npub: &str) -> Option<[u8; 32]> {
    use bech32::{Bech32, primitives::decode::CheckedHrpstring};
    // NIP-19 is classic bech32, never bech32m
    let checked = CheckedHrpstring::new::<Bech32>(npub).ok()?;
    if checked.hrp().to_lowercase() != "npub" {
        return None;
    }
    checked.byte_iter().collect::<Vec<u8>>().try_into().ok()
}

/// A share as it is on file. LUD-26's is `hex(chain code || P)`; a username
/// registered before it holds `hex(x(P) || chain code)`, the superseded
/// 64-byte `cx1`. Those keep auto-minting under the old purpose-2 tweak, so
/// an address does not stop working the day the mint upgrades, until their
/// owner moves them to a share with an update signed by the old key.
pub(crate) enum Share {
    Current(Cx1),
    Legacy(LegacyCx1),
}

impl Share {
    pub(crate) fn on_file(cx1_hex: &str) -> Option<Self> {
        let bytes = hex::decode(cx1_hex).ok()?;
        match bytes.len() {
            65 => decode_cx1(&encode_cx1(&Cx1 {
                chain_code: bytes[..32].try_into().ok()?,
                pubkey: bytes[32..].try_into().ok()?,
            }))
            .map(Share::Current),
            64 => Some(Share::Legacy(LegacyCx1 {
                pubkey_x_only: bytes[..32].try_into().ok()?,
                chain_code: bytes[32..].try_into().ok()?,
            })),
            _ => None,
        }
    }

    pub(crate) fn of(cx1: &Cx1) -> String {
        hex::encode([&cx1.chain_code[..], &cx1.pubkey[..]].concat())
    }

    /// `x(P)`: what the share's proofs verify against.
    fn xp(&self) -> [u8; 32] {
        match self {
            Share::Current(cx1) => cx1.pubkey_x_only(),
            Share::Legacy(cx1) => cx1.pubkey_x_only,
        }
    }

    pub(crate) fn cx1(&self) -> String {
        match self {
            Share::Current(cx1) => encode_cx1(cx1),
            Share::Legacy(cx1) => encode_legacy_cx1(cx1),
        }
    }

    pub(crate) fn is_legacy(&self) -> bool {
        matches!(self, Share::Legacy(_))
    }

    /// `hex(Q)` of the share's note `index`.
    fn note_id(&self, index: u32) -> Option<String> {
        match self {
            Share::Current(cx1) => derive_note_pubkey(cx1, index).ok(),
            Share::Legacy(cx1) => {
                legacy_derive_note_pubkey(cx1, Some(LEGACY_PURPOSE_LIGHTNING_ADDRESS), index).ok()
            }
        }
        .map(hex::encode)
    }
}

/// The note `index` of the share on file, for the store to credit.
pub(crate) fn share_note_id(cx1_hex: &str, index: u32) -> Option<String> {
    Share::on_file(cx1_hex)?.note_id(index)
}

/// Does `sig` verify against `signer` (an `x(P)`), over this action's message
/// for `domain`, `username` and, for register and update, `cx1`?
pub(crate) fn proves(
    action: &str,
    domain: &str,
    username: &str,
    cx1: Option<&str>,
    signer: [u8; 32],
    sig: &str,
) -> bool {
    let Ok(digest) = address_proof_digest(action, domain, username, cx1) else {
        return false;
    };
    let Some(sig) = hex::decode(sig.trim())
        .ok()
        .and_then(|b| <[u8; 64]>::try_from(b).ok())
    else {
        return false;
    };
    let Ok(pk) = XOnlyPublicKey::from_byte_array(signer) else {
        return false;
    };
    schnorr::verify(&schnorr::Signature::from_byte_array(sig), &digest, &pk).is_ok()
}

impl AppState {
    /// The mint's own address: `_`, its configured username, and always
    /// `mint`, where LUD-26 has a wallet find the mint `payRequest` from the
    /// domain alone.
    fn is_own_username(&self, username: &str) -> bool {
        let username = username.to_ascii_lowercase();
        username == "_"
            || username == "mint"
            || username == self.settings.username.to_ascii_lowercase()
    }

    /// The domain this request reached the mint at, which its certificates
    /// and registration proofs name.
    fn domain(&self, request_host: Option<&str>) -> String {
        let (_, host) = self.settings.public_base_url_and_host(request_host);
        spend_domain_of(&host).unwrap_or(host)
    }

    /// A registered username's branch, while registration is enabled.
    fn registered_branch(&self, username: &str) -> MintResult<Option<String>> {
        if !self.settings.username_registration_enabled {
            return Ok(None);
        }
        Ok(self.store.username_branch(&username.to_ascii_lowercase())?)
    }

    pub fn mint_pubkey(&self) -> Option<String> {
        self.ln.node_id()
    }

    /// The node id every note's certificate is signed with, which LUD-25
    /// puts on every withdrawRequest. Without a node there is none, and no
    /// note can be described.
    fn signer(&self) -> MintResult<String> {
        match self.mint_pubkey() {
            Some(key) => Ok(key),
            None => reject(CERTIFICATES_UNAVAILABLE),
        }
    }

    /// A `cs1` certificate over `(domain, Q, amount)`, signed by this node at
    /// its own clock's now, never ahead of it (LUD-25). Every note is
    /// certified, so a failure to sign is an error, never a missing `c`.
    fn certificate(&self, domain: &str, note_id: &str, amount_msat: u64) -> MintResult<String> {
        let t = u32::try_from(db::now())
            .map_err(|_| MintError::Internal(anyhow::anyhow!("the clock is past 2106")))?;
        let message = note_signature_message_for_hash(note_id, domain, amount_msat, t)
            .ok_or_else(|| MintError::Internal(anyhow::anyhow!("no domain in {domain:?}")))?;
        match self.ln.sign_message(&message) {
            Ok(sig) => Ok(encode_cs1_with_amount(amount_msat, &sig, t)),
            Err(e) => {
                log::warn!("could not certify a note: {e:#}");
                reject(CERTIFICATES_UNAVAILABLE)
            }
        }
    }

    // ---- payRequest (minting) ----

    /// The metadata a username's payRequest advertises, and its invoices commit to.
    fn pay_metadata(&self, username: &str, host: &str) -> String {
        json!([
            [
                "text/plain",
                format!("Mint an lnurlcash bearer note on {host}")
            ],
            ["text/identifier", format!("{username}@{host}")],
        ])
        .to_string()
    }

    /// LUD-25's `lnurlcash` object on the mint payRequest, the same on
    /// every Lightning Address (LUD-26).
    fn lnurlcash_pay(&self, base: &str) -> Value {
        compact(json!({
            "withdrawLink": format!("{base}/w"),
            // the key every note's certificate is signed with (LUD-25)
            "mintPubkey": self.mint_pubkey(),
            "fees": self.settings.fees_json(),
        }))
    }

    /// `GET /.well-known/lnurlp/<username>`: LUD-16 payRequest that mints a
    /// note. At the mint's own address, `?cx1=` is LUD-26's check instead.
    pub fn pay_request(
        &self,
        username: &str,
        cx1: Option<&str>,
        request_host: Option<&str>,
    ) -> MintResult<Value> {
        let username = address_name(username);
        let own = self.is_own_username(&username);
        if !own && self.registered_branch(&username)?.is_none() {
            return reject("unknown user");
        }
        if let (true, Some(cx1), true) = (own, cx1, self.settings.username_registration_enabled) {
            return self.check_cx1(cx1);
        }
        let (base, host) = self.settings.public_base_url_and_host(request_host);
        // the fixed identity always names itself by its canonical username, so
        // its callback can rebuild the same metadata the invoice commits to
        let name = if own {
            self.settings.username.to_ascii_lowercase()
        } else {
            username.clone()
        };
        let callback = if own {
            format!("{base}/p/cb")
        } else {
            format!("{base}/p/{name}")
        };
        Ok(compact(json!({
            "tag": "payRequest",
            "callback": callback,
            "minSendable": self.settings.min_sendable(),
            "maxSendable": self.settings.max_sendable_msat,
            "metadata": self.pay_metadata(&name, &host),
            // a mint payRequest is one with a comment of at least 64; a
            // registered address mints onto its own share, so it takes none
            // and is no mint payRequest (LUD-26)
            "commentAllowed": if own { Some(64) } else { None },
            "lnurlcash": self.lnurlcash_pay(&base),
        })))
    }

    /// `GET /p/cb` and `GET /p/<username>`: an invoice that, once paid, credits
    /// the note named by `comment` (fixed identity) or the next unused note
    /// of the username's share, picked when it settles (LUD-26 auto-mint).
    /// It quotes the `credit` the note will hold.
    pub fn pay_callback(
        &self,
        username: Option<&str>,
        amount: u64,
        comment: Option<&str>,
        request_host: Option<&str>,
    ) -> MintResult<Value> {
        let s = &self.settings;
        if s.sunset_mint {
            return reject("This mint is sunsetting - minting is disabled.");
        }
        let username = username.map(address_name);
        let username = match username {
            Some(name) if self.is_own_username(&name) => None,
            other => other,
        };
        if let Some(name) = &username {
            if self.registered_branch(name)?.is_none() {
                return reject("unknown user");
            }
        }
        // LUD-25's floor comes first: it is the one reason a wallet acts on
        let credit = s.mint_credit_msat(amount);
        if credit < MIN_NOTE_MSAT {
            return reject(INSUFFICIENT_VALUE);
        }
        if amount < s.min_sendable_msat {
            return reject("Amount too low.");
        }
        if amount > s.max_sendable_msat {
            return reject("Amount too high.");
        }
        if credit < s.min_mint_msat {
            return reject(format!(
                "Amount too low to mint a note (min {} msat net of fees).",
                s.min_mint_msat
            ));
        }
        let (base, host) = s.public_base_url_and_host(request_host);
        let name = username
            .clone()
            .unwrap_or_else(|| s.username.to_ascii_lowercase());
        let metadata = self.pay_metadata(&name, &host);

        let note_id = match &username {
            Some(_) => None,
            None => {
                let Some(note_id) = comment.and_then(spend::note_id_of_ref) else {
                    return reject(
                        "Missing or malformed comment: a cp1<Q>, or a bearer note's \
                         hex-encoded 32-byte hash, is required to mint.",
                    );
                };
                // answered by its state before an invoice exists for it; the
                // same request again is a retry, answered with its invoice
                let state = self.store.note_state(&note_id)?;
                if let NoteState::Pending { .. } = state {
                    if let Some(open) = self.store.open_mint(&note_id)? {
                        if open.requested_msat == Some(amount) {
                            return self.mint_answer(
                                &open.payment_hash,
                                &open.pr,
                                open.credit_msat,
                                &base,
                            );
                        }
                    }
                }
                fresh(state)?;
                if self.names_share_key(&note_id)? {
                    return reject(
                        "That key belongs to a registered Lightning Address: mint with a key \
                         of your own.",
                    );
                }
                Some(note_id)
            }
        };
        if let Err(e) = self.ln.ready() {
            log::warn!("refusing a mint: {e:#}");
            return reject("Minting is temporarily unavailable.");
        }
        let invoice = match (&username, &note_id) {
            (Some(name), _) => {
                // keys the invoice's preimage; the note is picked at settlement
                let label = format!("address:{}", hex::encode(rand::random::<[u8; 16]>()));
                let invoice = self
                    .ln
                    .create_invoice(amount, &metadata, &label)
                    .map_err(MintError::Internal)?;
                self.store.create_address_mint(
                    &invoice.payment_hash,
                    &invoice.bolt11,
                    credit,
                    amount,
                    name,
                    &label,
                )?;
                invoice
            }
            (None, Some(note_id)) => {
                let invoice = self
                    .ln
                    .create_invoice(amount, &metadata, note_id)
                    .map_err(MintError::Internal)?;
                self.store.create_mint(
                    &invoice.payment_hash,
                    &invoice.bolt11,
                    credit,
                    amount,
                    note_id,
                )?;
                invoice
            }
            (None, None) => unreachable!("a mint without a username names its note"),
        };
        self.mint_answer(&invoice.payment_hash, &invoice.bolt11, credit, &base)
    }

    /// A mint invoice's answer: the invoice, its quoted `credit` and, where
    /// enabled, its LUD-21 `verify`, the same for every retry.
    fn mint_answer(
        &self,
        payment_hash: &str,
        pr: &str,
        credit_msat: u64,
        base: &str,
    ) -> MintResult<Value> {
        // unguessable: never the payment hash, which the payer's wallet,
        // and anyone it shows the invoice to, knows (LUD-25)
        let verify = match self.settings.verify_enabled {
            true => {
                let token = match self.store.mint_token(payment_hash)? {
                    Some(token) => token,
                    None => self.store.issue_mint_token(payment_hash)?,
                };
                Some(format!("{base}/verify/{token}"))
            }
            false => None,
        };
        Ok(compact(json!({
            "pr": pr,
            "routes": [],
            "disposable": false,
            "verify": verify,
            "lnurlcash": {"credit": credit_msat},
        })))
    }

    /// Whether `note_id` is one of the next keys of a registered share,
    /// which anybody can compute from its public `cx1`. Named in mint
    /// invoices nobody pays, they would burn one by one and hide the share's
    /// later notes from recovery, so LUD-26 refuses them in a mint `comment`.
    fn names_share_key(&self, note_id: &str) -> MintResult<bool> {
        if !self.settings.username_registration_enabled {
            return Ok(false);
        }
        let shares = self.store.list_usernames()?;
        let mut cache = self.share_keys.lock().unwrap_or_else(|e| e.into_inner());
        let mut found = false;
        let mut live = HashSet::new();
        for (_, cx1_hex, next) in shares {
            let (from, keys) = cache
                .entry(cx1_hex.clone())
                .or_insert_with(|| (u32::MAX, HashSet::new()));
            if *from != next {
                let share = Share::on_file(&cx1_hex);
                *keys = (next..next.saturating_add(SHARE_LOOKAHEAD))
                    .filter_map(|i| share.as_ref()?.note_id(i))
                    .collect();
                *from = next;
            }
            found |= keys.contains(note_id);
            live.insert(cx1_hex);
        }
        cache.retain(|cx1_hex, _| live.contains(cx1_hex));
        Ok(found)
    }

    /// `POST /p/<username>` with `amount` and `k1`: LUD-26's internal
    /// transfer. The note is burned and its full value credited, free of
    /// fees, to the next unused note of the username's share, which the
    /// payer never learns.
    pub fn internal_transfer(
        &self,
        username: &str,
        amount: u64,
        k1: &str,
        request_host: Option<&str>,
    ) -> MintResult<Value> {
        let username = address_name(username);
        if self.is_own_username(&username) || self.registered_branch(&username)?.is_none() {
            return reject("unknown user");
        }
        let s = &self.settings;
        if amount < s.min_sendable() || amount > s.max_sendable_msat {
            return reject("Amount outside what this address accepts.");
        }
        let (note_id, state) = self.verified_note(k1)?;
        let note_ids = [note_id];
        // a retry, the same note to the same username, gets its original answer
        if let Some(burn) = self.store.find_burn(&note_ids)? {
            if burn.to_username.as_deref() == Some(username.as_str())
                && burn.outputs.first().map(|o| o.1) == Some(amount)
            {
                return Ok(json!({"status": "OK"}));
            }
        }
        let value = outstanding(state)?;
        if amount != value {
            return reject(format!(
                "amount must be the note's full value, {value} msat - split it first."
            ));
        }
        let credited =
            self.store
                .transfer_to_username(&note_ids, &username, amount, &share_note_id)?;
        log::info!(
            "TRANSFER {} -> {username}: {credited} {amount} msat ({})",
            note_ids[0],
            self.domain(request_host)
        );
        Ok(json!({"status": "OK"}))
    }

    /// `GET /verify/<token>`: LUD-21, for a mint invoice or a melt, by the
    /// unguessable token handed out with it. Settlement is what the store
    /// recorded from the node's own events; a mint's preimage is recomputed
    /// by the node, never stored. `verify_enabled` gates mint invoices only:
    /// a melt's `verify` is LUD-25's, always on.
    pub fn verify(&self, token: &str) -> MintResult<Value> {
        let Some((payment_hash, kind)) = self.store.verify_token(token)? else {
            return reject("Not found");
        };
        let payment_hash = payment_hash.as_str();
        match kind {
            VerifyKind::Mint => {
                let Some(pr) = self.store.mint_pr(payment_hash)? else {
                    return reject("Not found");
                };
                if !self.settings.verify_enabled {
                    return reject("Not found");
                }
                let settled = self.store.mint_settled(payment_hash)?;
                Ok(compact(json!({
                    "status": "OK",
                    "settled": settled,
                    "preimage": match self.store.mint_preimage_label(payment_hash)? {
                        Some(label) if settled => Some(hex::encode(self.ln.mint_preimage(&label))),
                        _ => None,
                    },
                    "pr": pr,
                })))
            }
            VerifyKind::AddressFee => {
                let Some(fee) = self.store.address_fee(payment_hash)? else {
                    return reject("Not found");
                };
                Ok(compact(json!({
                    "status": "OK",
                    "settled": fee.paid,
                    "preimage": fee.paid.then(|| hex::encode(self.ln.mint_preimage(&fee.label))),
                    "pr": fee.pr,
                })))
            }
            VerifyKind::Melt => {
                let Some(pr) = self.store.melt_pr(payment_hash)? else {
                    return reject("Not found");
                };
                let settled = self.store.melt_settled(payment_hash)?;
                // neither settled nor holding its note: the payment failed
                // and the note is outstanding again (LUD-25)
                if !settled && !self.store.melt_pending(payment_hash)? {
                    return reject("Not found");
                }
                Ok(compact(json!({
                    "status": "OK",
                    "settled": settled,
                    "preimage": if settled { self.store.melt_preimage(payment_hash)? } else { None },
                    "pr": pr,
                })))
            }
        }
    }

    /// A melt's `OK`: what it answered first, and every retry since.
    fn melt_answer(&self, pr: &str, token: &str, request_host: Option<&str>) -> Value {
        let (base, _) = self.settings.public_base_url_and_host(request_host);
        json!({
            "status": "OK",
            "pr": pr,
            "verify": format!("{base}/verify/{token}"),
        })
    }

    // ---- withdrawRequest (redeeming) ----

    /// The note `k1` spends and where it stands, once the spend is verified
    /// to open it. Every state is returned: LUD-25 answers each by its own.
    fn verified_note(&self, k1: &str) -> MintResult<(String, NoteState)> {
        let Some(parsed) = spend::parse(k1) else {
            return reject(spend::INVALID_K1);
        };
        let state = self.store.note_state(&parsed.note_id)?;
        if let Some(reason) = spend::verify(
            &parsed,
            state.locked_at(),
            &self.settings.spend_domains(),
            db::now(),
        ) {
            return reject(reason);
        }
        Ok((parsed.note_id, state))
    }

    /// `GET /w?k1=<spend>` or `GET /w?p=<cp1>`: read-only; the note's value.
    pub fn withdraw_request(
        &self,
        k1: Option<&str>,
        p: Option<&str>,
        request_host: Option<&str>,
    ) -> MintResult<Value> {
        let (note_id, state) = match (k1, p) {
            (Some(k1), None) => self.verified_note(k1)?,
            (None, Some(p)) => {
                let Some(note_id) = spend::note_id_of_ref(p) else {
                    return reject("Invalid p.");
                };
                let state = self.store.note_state(&note_id)?;
                (note_id, state)
            }
            _ => return reject("Specify exactly one of k1 or p."),
        };
        let mint_pubkey = self.signer()?;
        // A burned or pending note is worth 0 and uncertified: never
        // advertised as withdrawable, yet still a note, which a LUD-26
        // recovery scan counts as a used index (LUD-25). The callback says
        // which: "already in use" or "pending".
        let (value, c) = match state {
            NoteState::Unknown => return reject(UNKNOWN_NOTE),
            NoteState::Outstanding { amount_msat, .. } => {
                let domain = self.domain(request_host);
                let c = self.certificate(&domain, &note_id, amount_msat)?;
                (amount_msat, Some(c))
            }
            NoteState::Pending { .. } | NoteState::Burned { .. } => (0, None),
        };
        // a wallet that invoices only in whole satoshis can still melt a
        // note with a msat remainder (luds b071263)
        let (min, max) = melt_bounds(value);
        let (base, host) = self.settings.public_base_url_and_host(request_host);
        Ok(compact(json!({
            "tag": "withdrawRequest",
            "callback": format!("{base}/w/cb"),
            "k1": k1,
            "minWithdrawable": min,
            "maxWithdrawable": max,
            "defaultDescription": format!("lnurlcash bearer note on {host}"),
            // LUD-19: the mint payRequest
            "payLink": format!("{base}/.well-known/lnurlp/mint"),
            // carrying lnurlcash is what makes this withdrawRequest a note
            "lnurlcash": compact(json!({
                "mintPubkey": mint_pubkey,
                "fees": self.settings.fees_json(),
                "c": c,
            })),
        })))
    }

    /// `GET /w/cb?k1=..&pr=..`: a melt, plain LUD-03. The note is held
    /// pending until the payment settles (burned) or fails (restored).
    pub fn melt_request(
        &self,
        k1: &str,
        pr: &str,
        request_host: Option<&str>,
    ) -> MintResult<Value> {
        let (note_id, state) = self.verified_note(k1)?;
        // a retried melt, the same note into the same invoice, gets its
        // original answer while that melt stands: pending or settled (LUD-25)
        if let Some(token) = self.store.accepted_melt(&note_id, pr)? {
            return Ok(self.melt_answer(pr, &token, request_host));
        }
        let value = outstanding(state)?;
        self.melt(vec![note_id], pr, value, request_host)
    }

    /// `POST /w/cb`: LUD-25's swap. Every `k1` is burned and a note minted
    /// at every `p`: each but the last worth its `amount`, in order, the
    /// last the rest. Rotate, split and merge alike, and free.
    pub fn swap(
        &self,
        k1s: &[String],
        ps: &[String],
        amounts: &[u64],
        request_host: Option<&str>,
    ) -> MintResult<Value> {
        let s = &self.settings;
        if k1s.is_empty() {
            return reject("missing k1");
        }
        if ps.is_empty() {
            return reject("missing p");
        }
        if k1s.len() > s.max_k1s {
            return reject(spend::TOO_MANY_K1);
        }
        if ps.len() > s.max_k1s {
            return reject(spend::TOO_MANY_P);
        }
        if amounts.len() + 1 != ps.len() {
            return reject(format!(
                "a swap carries one fewer amount than p: {} p, {} amount",
                ps.len(),
                amounts.len()
            ));
        }
        if amounts.contains(&0) {
            return reject("amount must be a positive whole number of msat.");
        }
        if s.sunset_mint && ps.len() > k1s.len() {
            return reject("This mint is sunsetting - splitting is disabled.");
        }
        // outputs are validated before any note is touched, compared as Q:
        // a cp1 and its hex h are one note
        let mut outputs = Vec::with_capacity(ps.len());
        for p in ps {
            match spend::note_id_of_ref(p) {
                Some(id) => outputs.push(id),
                None => return reject("Invalid p."),
            }
        }
        let mut seen = HashSet::new();
        if !outputs.iter().all(|id| seen.insert(id)) {
            return reject("two p are the same note");
        }

        // every spend must open its note, or nothing happens
        let mut notes = Vec::with_capacity(k1s.len());
        for k1 in k1s {
            notes.push(self.verified_note(k1)?);
        }
        let note_ids: Vec<String> = notes.iter().map(|(id, _)| id.clone()).collect();
        // compared as Q, never as raw k1s: a hex preimage and its cw1, or a
        // ck1 and a cw1 of a key with a script tree, are one note
        let mut seen = HashSet::new();
        if !note_ids.iter().all(|id| seen.insert(id)) {
            return reject("the same note is spent twice");
        }

        let domain = self.domain(request_host);
        // a retry, the same notes into the same p and amounts in the same
        // order, gets its original answer (LUD-25)
        if let Some(burn) = self.store.find_burn(&note_ids)? {
            let same = burn.to_username.is_none()
                && burn.outputs.len() == outputs.len()
                && burn
                    .outputs
                    .iter()
                    .zip(&outputs)
                    .all(|((id, _), p)| id == p)
                && burn.outputs.iter().zip(amounts).all(|((_, a), b)| a == b);
            if same {
                return self.swap_answer(&domain, &burn.outputs);
            }
        }
        let mut value_in = 0u64;
        for (_, state) in &notes {
            value_in = value_in.saturating_add(outstanding(*state)?);
        }
        for id in &outputs {
            fresh(self.store.note_state(id)?)?;
        }
        let Some(rest) = swap_remainder(value_in, amounts) else {
            return reject(INSUFFICIENT_VALUE);
        };
        let outputs: Vec<(String, u64)> = outputs
            .into_iter()
            .zip(amounts.iter().copied().chain([rest]))
            .collect();
        // certified first: a note that can't be certified is never minted
        let answer = self.swap_answer(&domain, &outputs)?;
        self.store.swap(&note_ids, &outputs)?;
        Ok(answer)
    }

    /// A swap's `OK`: one certificate per `p`, in the order of the request.
    fn swap_answer(&self, domain: &str, outputs: &[(String, u64)]) -> MintResult<Value> {
        let c = outputs
            .iter()
            .map(|(id, amount)| self.certificate(domain, id, *amount))
            .collect::<MintResult<Vec<_>>>()?;
        Ok(json!({"status": "OK", "c": c}))
    }

    /// Reserve the notes and start paying `pr` (LUD-03 answers before the
    /// payment settles). The node's events burn the notes once it settles,
    /// or release them once it provably failed (`ln/events.rs`).
    fn melt(
        &self,
        note_ids: Vec<String>,
        pr: &str,
        total: u64,
        request_host: Option<&str>,
    ) -> MintResult<Value> {
        let decoded = self.ln.decode_invoice(pr);
        // this mint's own address fee invoice: settled here, no payment
        // leaves (LUD-26 lets a wallet melt a note it holds into it)
        if let Ok(d) = &decoded {
            if let Some(fee) = self.store.address_fee(&d.payment_hash)? {
                if fee.pr.eq_ignore_ascii_case(pr.trim()) {
                    return self.melt_into_address_fee(
                        &note_ids,
                        pr,
                        d.amount_msat,
                        total,
                        &fee,
                        request_host,
                    );
                }
            }
        }
        if let Err(e) = self.ln.ready() {
            log::warn!("refusing a melt: {e:#}");
            return reject("Melting is temporarily unavailable.");
        }
        let decoded = match decoded {
            Ok(d) => d,
            Err(e) => return reject(format!("Invalid invoice: {e}")),
        };
        let (min, max) = melt_bounds(total);
        if decoded.amount_msat.is_some_and(|a| a < min || a > max) {
            return reject(melt_amount_reason(total));
        }
        let hash = decoded.payment_hash;
        if self.store.mint_pr(&hash)?.is_some()
            || self.ln.node_id().as_ref() == Some(&decoded.payee)
        {
            return reject("Cannot melt into an invoice this mint issued itself.");
        }
        // refuses an invoice another melt is paying or paid; once that
        // payment failed, the node resends it for this one (LUD-25)
        self.store.mark_pending(&note_ids, &hash)?;
        let token = match self.store.record_melt(&hash, pr, &note_ids[0]) {
            Ok(token) => token,
            Err(e) => {
                // nothing was paid: release the reservation
                let _ = self.store.restore_melt(&hash);
                return Err(e.into());
            }
        };
        // reconciliation must not mistake a payment being handed to the node
        // right now for one that never left
        self.track_melt(&hash, true);
        // what the pr leaves of the value, under 1000 msat, the mint keeps
        let sent = self
            .ln
            .pay(pr, total, self.settings.melt_fee_limit_msat(total));
        self.track_melt(&hash, false);
        match sent {
            Ok(()) | Err(PayError::InFlight) => {}
            Err(PayError::NotSent(reason)) => {
                self.store.abort_melt(&hash)?;
                log::info!("melt {hash}: not sent ({reason}) - restored {note_ids:?}");
                return reject(reason);
            }
        }
        Ok(self.melt_answer(pr, &token, request_host))
    }

    /// A melt into this mint's own address fee invoice: the notes are
    /// burned and the held username registered at once, with nothing to
    /// route. Its answer is a melt's, `verify` included.
    fn melt_into_address_fee(
        &self,
        note_ids: &[String],
        pr: &str,
        invoice_msat: Option<u64>,
        total: u64,
        fee: &db::AddressFee,
        request_host: Option<&str>,
    ) -> MintResult<Value> {
        let (min, max) = melt_bounds(total);
        let Some(paid) = invoice_msat.filter(|a| (min..=max).contains(a)) else {
            return reject(melt_amount_reason(total));
        };
        let (username, token) =
            self.store
                .pay_address_fee_with_notes(note_ids, &fee.payment_hash, paid)?;
        log::info!(
            "REGISTER {username} (address fee {paid} msat paid with {} note(s), {})",
            note_ids.len(),
            fee.payment_hash
        );
        Ok(self.melt_answer(pr, &token, request_host))
    }

    fn track_melt(&self, payment_hash: &str, start: bool) {
        let mut live = self
            .in_flight_melts
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let count = live.entry(payment_hash.to_string()).or_insert(0);
        if start {
            *count += 1;
        } else {
            *count = count.saturating_sub(1);
            if *count == 0 {
                live.remove(payment_hash);
            }
        }
    }

    /// What the notes reserved by a melt are worth: its invoice's amount.
    fn melt_total(&self, note_ids: &[String]) -> MintResult<u64> {
        let mut total = 0;
        for id in note_ids {
            total += self.store.note_record(id)?.map_or(0, |r| r.amount_msat);
        }
        Ok(total)
    }

    fn melt_in_flight(&self, payment_hash: &str) -> bool {
        self.in_flight_melts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(payment_hash)
    }

    /// Resolve melts whose outcome no event resolved: a crash between
    /// reserving the notes and handing the payment to the node, or an event
    /// lost to an earlier version. Returns what was done, by payment hash.
    ///
    /// The node's payment store decides: a success burns the notes, a failure
    /// releases them, a pending payment is left to its event. A payment the
    /// store never heard of is sent again, its original invoice, once a
    /// channel is usable: LDK keys it by payment hash, so it can never go out
    /// twice. A resend refused before anything left is recorded as failed by
    /// the node, and released on the next round.
    pub fn reconcile_pending_melts(&self) -> MintResult<Value> {
        let mut report = Map::new();
        for (hash, note_ids) in self.store.pending_melts()? {
            if self.melt_in_flight(&hash) {
                report.insert(hash, json!("in flight"));
                continue;
            }
            let outcome = match self.ln.payment_status(&hash) {
                Ok(PayStatus::Complete) => {
                    let (burned, amount) = self.store.finalize_melt(&hash, None)?;
                    log::info!(
                        "MELT payment_hash={hash} notes={burned:?} amount_msat={amount} (reconciled)"
                    );
                    "finalized"
                }
                Ok(PayStatus::Failed) => {
                    self.store.restore_melt(&hash)?;
                    log::info!("reconcile: melt {hash} failed - restored {note_ids:?}");
                    "restored"
                }
                // still reconnecting: a send now could only fail
                Ok(PayStatus::Absent) if !self.ln.has_usable_channel() => "waiting for a channel",
                Ok(PayStatus::Absent) => match self.store.melt_pr(&hash)? {
                    Some(pr) => {
                        let total = self.melt_total(&note_ids)?;
                        match self
                            .ln
                            .pay(&pr, total, self.settings.melt_fee_limit_msat(total))
                        {
                            Ok(()) | Err(PayError::InFlight) => {
                                log::info!("reconcile: melt {hash} was never sent - sent it now");
                                "resent"
                            }
                            Err(PayError::NotSent(reason)) => {
                                log::warn!(
                                    "reconcile: melt {hash} could not be sent ({reason}); the node \
                                     recorded it failed, its notes are released next round"
                                );
                                "unsent"
                            }
                        }
                    }
                    None => {
                        log::warn!("reconcile: melt {hash} has no invoice on record");
                        "unknown"
                    }
                },
                Ok(PayStatus::Pending) => "pending",
                Err(e) => {
                    log::warn!("reconcile: melt {hash}: {e:#}");
                    "unknown"
                }
            };
            report.insert(hash, json!(outcome));
        }
        Ok(Value::Object(report))
    }

    // ---- Lightning Address registration (LUD-26) ----
    //
    // At the address itself: POST registers, PUT moves it to a new share,
    // DELETE frees it. Every proof is a share's own key over a message that
    // binds this mint's domain, the username and, for register and update,
    // the cx1 put on file.

    /// `POST /.well-known/lnurlp/<username>`: `cx1`, `sig`, optional `npub`.
    /// Never overwrites a registration, and never takes a share twice; the
    /// same registration again is a retry, answered as the first was.
    pub fn register(
        &self,
        username: &str,
        cx1: &str,
        sig: &str,
        npub: Option<&str>,
        request_host: Option<&str>,
    ) -> MintResult<Value> {
        if !self.settings.username_registration_enabled {
            return reject("Not found");
        }
        // a LUD-16 username as it is, never lowercased into one
        if !valid_username(username) || self.is_own_username(username) {
            return reject("Invalid or reserved username.");
        }
        let Some(share) = decode_cx1(cx1) else {
            return reject("Invalid cx1.");
        };
        let nostr_pubkey = match npub {
            None => None,
            Some(_) if !self.settings.nip05_enabled => {
                return reject("npub registration (NIP-05) is disabled on this mint.");
            }
            Some(npub) => match decode_npub(npub) {
                Some(key) => Some(hex::encode(key)),
                None => return reject("Invalid npub."),
            },
        };
        let domain = self.domain(request_host);
        if !proves(
            "register",
            &domain,
            username,
            Some(cx1),
            share.pubkey_x_only(),
            sig,
        ) {
            return reject("Invalid ownership signature.");
        }
        let on_file = Share::of(&share);
        // LUD-26 answers a valid POST by the first of: a retry, a used
        // share, a taken username
        if let Some((name, pr)) = self.store.registration_of(&on_file)? {
            if name == username {
                return Ok(match pr {
                    Some(pr) => json!({"status": "OK", "pr": pr}),
                    None => json!({"status": "OK"}),
                });
            }
        }
        let xp = hex::encode(share.pubkey_x_only());
        if self.store.key_accepted(&xp)? {
            return Err(StoreError::KeyUsed.into());
        }
        let fee = self.settings.address_fee();
        if fee == 0 {
            self.store
                .register_username(username, &on_file, &xp, nostr_pubkey.as_deref())?;
            return Ok(json!({"status": "OK"}));
        }
        // LUD-26's address fee: the username is held for this registration
        // until its invoice is paid, and released if it expires unpaid.
        // A taken username is refused before an invoice exists for it.
        if self.store.username_taken(username)? {
            return Err(StoreError::AlreadyRegistered.into());
        }
        if let Err(e) = self.ln.ready() {
            log::warn!("refusing a registration: {e:#}");
            return reject("Registration is temporarily unavailable.");
        }
        let (_, host) = self.settings.public_base_url_and_host(request_host);
        // keys the invoice's preimage, as an address mint's label does
        let label = format!("address-fee:{}", hex::encode(rand::random::<[u8; 16]>()));
        let invoice = self
            .ln
            .create_address_fee_invoice(fee, &format!("Register {username}@{host}"), &label)
            .map_err(MintError::Internal)?;
        self.store.hold_username(
            &invoice.payment_hash,
            &invoice.bolt11,
            username,
            &on_file,
            &xp,
            nostr_pubkey.as_deref(),
            fee,
            &label,
            db::now() + u64::from(INVOICE_EXPIRY_SECS),
        )?;
        log::info!(
            "HOLD {username} for its address fee, {fee} msat ({})",
            invoice.payment_hash
        );
        // no fee is advertised in advance: this pr is the quote
        Ok(json!({"status": "OK", "pr": invoice.bolt11}))
    }

    /// `PUT /.well-known/lnurlp/<username>`: `cx1` (the new share), `sig` by
    /// the key on file over the update message, `newsig` by the new share
    /// over the register message. The username is never free in between,
    /// and the same update again is a retry.
    pub fn update(
        &self,
        username: &str,
        cx1: &str,
        sig: &str,
        newsig: &str,
        request_host: Option<&str>,
    ) -> MintResult<Value> {
        if !self.settings.username_registration_enabled {
            return reject("Not found");
        }
        let username = username.to_ascii_lowercase();
        // free or only held: LUD-26's "unknown user"
        let Some(on_file) = self.registered_branch(&username)? else {
            return reject("unknown user");
        };
        let on_file = Share::on_file(&on_file)
            .ok_or_else(|| MintError::Internal(anyhow::anyhow!("corrupt cx1 on file")))?;
        let Some(share) = decode_cx1(cx1) else {
            return reject("Invalid cx1.");
        };
        let domain = self.domain(request_host);
        if !proves(
            "register",
            &domain,
            &username,
            Some(cx1),
            share.pubkey_x_only(),
            newsig,
        ) {
            return reject("Invalid ownership signature.");
        }
        // answered as the POST carrying newsig first: a retry finds the
        // username already on this share, whose key is no longer the one
        // `sig` was made by
        let new_on_file = Share::of(&share);
        if self.store.registration_of(&new_on_file)? == Some((username.clone(), None)) {
            return Ok(json!({"status": "OK"}));
        }
        let xp = hex::encode(share.pubkey_x_only());
        if self.store.key_accepted(&xp)? {
            return Err(StoreError::KeyUsed.into());
        }
        if !proves("update", &domain, &username, Some(cx1), on_file.xp(), sig) {
            return reject("Invalid ownership signature.");
        }
        self.store.update_username(&username, &new_on_file, &xp)?;
        Ok(json!({"status": "OK"}))
    }

    /// `GET /.well-known/lnurlp/mint?cx1=..`: LUD-26's check, which finds a
    /// share's username from its `cx1` alone, as recovery does.
    fn check_cx1(&self, cx1: &str) -> MintResult<Value> {
        let Some(share) = decode_cx1(cx1) else {
            return reject("Invalid cx1.");
        };
        if let Some((username, _)) = self.store.registration_of(&Share::of(&share))? {
            return Ok(json!({"status": "OK", "username": username}));
        }
        if self
            .store
            .key_accepted(&hex::encode(share.pubkey_x_only()))?
        {
            return Err(StoreError::KeyUsed.into());
        }
        reject("unknown cx1")
    }

    /// `DELETE /.well-known/lnurlp/<username>`: `sig` by the key on file.
    pub fn unregister(
        &self,
        username: &str,
        sig: &str,
        request_host: Option<&str>,
    ) -> MintResult<Value> {
        if !self.settings.username_registration_enabled {
            return reject("Not found");
        }
        let username = username.to_ascii_lowercase();
        let Some(on_file) = self.store.username_branch(&username)? else {
            return reject("unknown user");
        };
        let on_file = Share::on_file(&on_file)
            .ok_or_else(|| MintError::Internal(anyhow::anyhow!("corrupt cx1 on file")))?;
        if !proves(
            "unregister",
            &self.domain(request_host),
            &username,
            None,
            on_file.xp(),
            sig,
        ) {
            return reject("Invalid ownership signature.");
        }
        self.store.delete_username(&username)?;
        Ok(json!({"status": "OK"}))
    }

    /// `GET /.well-known/nostr.json?name=..`: NIP-05 for registered usernames.
    pub fn nip05(&self, name: Option<&str>) -> MintResult<Value> {
        if !self.settings.nip05_enabled {
            return reject("Not found");
        }
        let mut names = Map::new();
        if let (Some(name), true) = (name, self.settings.username_registration_enabled) {
            if let Some(pubkey) = self.store.nostr_pubkey(&name.to_ascii_lowercase())? {
                names.insert(name.to_string(), json!(pubkey));
            }
        }
        Ok(json!({"names": names}))
    }

    /// `GET /.well-known/lnurlw/<username>`: informational only. Describes
    /// this mint and points back at its payRequest; there is no balance here.
    pub fn mint_address(&self, username: &str, request_host: Option<&str>) -> MintResult<Value> {
        let username = address_name(username);
        let name = if self.is_own_username(&username) {
            self.settings.username.to_ascii_lowercase()
        } else if self.registered_branch(&username)?.is_some() {
            username
        } else {
            return reject("unknown user");
        };
        let (base, host) = self.settings.public_base_url_and_host(request_host);
        let info = self.ln.info().ok();
        Ok(compact(json!({
            "tag": "withdrawRequest",
            "callback": format!("{base}/w"),
            "minWithdrawable": self.settings.min_mint_msat,
            "maxWithdrawable": self.settings.max_mintable(),
            "defaultDescription": format!("lnurlcash bearer note on {host}"),
            "mintPubkey": info.as_ref().map(|i| i.id.clone()),
            "payLink": format!("{base}/.well-known/lnurlp/{name}"),
            "nodeAlias": info.as_ref().and_then(|i| i.alias.clone()),
            "nodeUri": info.as_ref().and_then(|i| i.uris.first().cloned()),
            "nodeUris": info.as_ref().filter(|i| !i.uris.is_empty()).map(|i| i.uris.clone()),
            "nodeColor": info.as_ref().and_then(|i| i.color.clone()),
            "nodeCapacity": info.as_ref().and_then(|i| i.capacity_msat),
            "nodeNumChannels": info.as_ref().and_then(|i| i.num_channels),
            "nodeNumPeers": info.as_ref().and_then(|i| i.num_peers),
            "sunsetDate": self.settings.sunset_date,
            "outstandingNotesMsat": self.store.stats()?.outstanding_msat,
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lnurlcash_core::{
        cash::{derive_cash_root, derive_service_root},
        recoverable::{cash_node_to_cx1, derive_share_node},
        signature::sign_address_proof,
    };

    #[test]
    fn usernames() {
        assert!(valid_username("alice.b-c_1"));
        assert!(!valid_username("Alice"));
        assert!(!valid_username(""));
        assert!(!valid_username(&"a".repeat(33)));
    }

    #[test]
    fn usernames_drop_their_tag() {
        assert_eq!(address_name("Alice+Coffee"), "alice");
        assert_eq!(address_name("bob"), "bob");
    }

    #[test]
    fn registration_proofs_bind_action_domain_username_and_cx1() {
        let root =
            derive_service_root(&derive_cash_root(&[3; 32]).unwrap(), "mint.example").unwrap();
        let node = derive_share_node(&root, 0, 0).unwrap();
        let share = cash_node_to_cx1(&node).unwrap();
        let cx1 = encode_cx1(&share);
        let other =
            encode_cx1(&cash_node_to_cx1(&derive_share_node(&root, 0, 1).unwrap()).unwrap());
        let sig = hex::encode(
            sign_address_proof(
                &node.private_key,
                "register",
                "mint.example",
                "alice",
                Some(&cx1),
            )
            .unwrap(),
        );
        let xp = share.pubkey_x_only();
        assert!(proves(
            "register",
            "mint.example",
            "alice",
            Some(&cx1),
            xp,
            &sig
        ));
        assert!(!proves(
            "update",
            "mint.example",
            "alice",
            Some(&cx1),
            xp,
            &sig
        ));
        assert!(!proves(
            "register",
            "other.example",
            "alice",
            Some(&cx1),
            xp,
            &sig
        ));
        assert!(!proves(
            "register",
            "mint.example",
            "bob",
            Some(&cx1),
            xp,
            &sig
        ));
        assert!(!proves(
            "register",
            "mint.example",
            "alice",
            Some(&other),
            xp,
            &sig
        ));
        assert!(!proves(
            "register",
            "mint.example",
            "alice",
            Some(&cx1),
            xp,
            "00"
        ));
        // a share on file reads back as itself
        let on_file = Share::on_file(&Share::of(&share)).unwrap();
        assert!(!on_file.is_legacy() && on_file.cx1() == cx1 && on_file.xp() == xp);
        assert_eq!(
            share_note_id(&Share::of(&share), 4),
            derive_note_pubkey(&share, 4).ok().map(hex::encode)
        );
    }

    #[test]
    fn npub_decodes() {
        // NIP-19's own example
        let npub = "npub10elfcs4fr0l0r8af98jlmgdh9c8tcxjvz9qkw038js35mp4dma8qzvjptg";
        assert_eq!(
            decode_npub(npub).map(hex::encode).as_deref(),
            Some("7e7e9c42a91bfef19fa929e5fda1b72e0ebc1a4c1141673e2794234d86addf4e")
        );
        assert!(decode_npub("npub1xyz").is_none());
    }
}
