//! The HTTP side: LNURL endpoints, always answering 200 with LUD-01's
//! `{"status": "ERROR", "reason"}` on failure.

use axum::{
    Json, Router,
    body::Bytes,
    extract::{Path, RawQuery, State},
    http::{HeaderMap, StatusCode, header},
    response::{Html, IntoResponse, Response},
    routing::get,
};
use serde_json::{Value, json};

use crate::{
    mint::{MintError, MintResult},
    state::AppState,
};

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(frontend))
        // LUD-26 registers at the very address it claims
        .route(
            "/.well-known/lnurlp/{username}",
            get(lnurlp)
                .post(register_username)
                .put(update_username)
                .delete(unregister_username)
                .options(preflight),
        )
        .route("/.well-known/lnurlw/{username}", get(lnurlw))
        .route("/.well-known/nostr.json", get(nostr_json))
        .route("/p/cb", get(pay_callback).post(transfer_to_mint))
        .route(
            "/p/{username}",
            get(pay_callback_for_username).post(internal_transfer),
        )
        .route("/verify/{token}", get(verify))
        .route("/w", get(withdraw_request))
        // a melt is LUD-03's GET, a swap a form POST (LUD-25)
        .route("/w/cb", get(melt).post(swap))
        .with_state(state)
}

fn respond(result: MintResult<Value>) -> Response {
    let body = result.unwrap_or_else(|e| json!({"status": "ERROR", "reason": e.reason()}));
    ([(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")], Json(body)).into_response()
}

/// The CORS preflight a browser wallet's PUT or DELETE needs (LUD-26).
async fn preflight() -> Response {
    (
        StatusCode::NO_CONTENT,
        [
            (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
            (
                header::ACCESS_CONTROL_ALLOW_METHODS,
                "GET, POST, PUT, DELETE, OPTIONS",
            ),
            (header::ACCESS_CONTROL_ALLOW_HEADERS, "content-type"),
        ],
    )
        .into_response()
}

fn request_host(headers: &HeaderMap) -> Option<&str> {
    headers.get(header::HOST).and_then(|h| h.to_str().ok())
}

fn owned_host(headers: &HeaderMap) -> Option<String> {
    request_host(headers).map(str::to_string)
}

/// Run `f` on the blocking pool: the store's lock, SQLite's fsyncs, the node's
/// calls and Bitcoin Core's interpreter must never hold an async worker, or
/// every other request waits behind them.
async fn blocking(f: impl FnOnce() -> MintResult<Value> + Send + 'static) -> MintResult<Value> {
    tokio::task::spawn_blocking(f)
        .await
        .unwrap_or_else(|e| Err(MintError::Internal(e.into())))
}

/// The query as ordered pairs.
fn query_pairs(query: Option<String>) -> Vec<(String, String)> {
    url::form_urlencoded::parse(query.unwrap_or_default().as_bytes())
        .into_owned()
        .collect()
}

/// A registration's parameters: the `application/x-www-form-urlencoded`
/// body LUD-26 sends them in, then the query.
///
/// A swap's and an internal transfer's are read from the body alone
/// ([`body_pairs`]), so that its spends stay out of the URL.
fn form_pairs(body: &[u8], query: Option<String>) -> Vec<(String, String)> {
    let mut pairs: Vec<(String, String)> = url::form_urlencoded::parse(body).into_owned().collect();
    pairs.extend(query_pairs(query));
    pairs
}

/// An `application/x-www-form-urlencoded` body as ordered pairs: `k1`, `p`
/// and `amount` repeat in a swap.
fn body_pairs(body: &[u8]) -> Vec<(String, String)> {
    url::form_urlencoded::parse(body).into_owned().collect()
}

/// Every value of a repeated parameter, in order.
fn params(pairs: &[(String, String)], name: &str) -> Vec<String> {
    pairs
        .iter()
        .filter(|(k, _)| k == name)
        .map(|(_, v)| v.clone())
        .collect()
}

fn param<'a>(pairs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

fn amount_param(pairs: &[(String, String)], name: &str) -> MintResult<Option<u64>> {
    match param(pairs, name) {
        None => Ok(None),
        Some(v) => v
            .parse()
            .map(Some)
            .map_err(|_| MintError::Reject(format!("Invalid {name}."))),
    }
}

fn required<'a>(pairs: &'a [(String, String)], name: &str) -> MintResult<&'a str> {
    param(pairs, name).ok_or_else(|| MintError::Reject(format!("Missing {name}.")))
}

async fn lnurlp(
    State(state): State<AppState>,
    Path(username): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let pairs = query_pairs(query);
    let host = owned_host(&headers);
    respond(
        blocking(move || state.pay_request(&username, param(&pairs, "cx1"), host.as_deref())).await,
    )
}

async fn lnurlw(
    State(state): State<AppState>,
    Path(username): Path<String>,
    headers: HeaderMap,
) -> Response {
    let host = owned_host(&headers);
    respond(blocking(move || state.mint_address(&username, host.as_deref())).await)
}

async fn nostr_json(State(state): State<AppState>, RawQuery(query): RawQuery) -> Response {
    let pairs = query_pairs(query);
    respond(blocking(move || state.nip05(param(&pairs, "name"))).await)
}

async fn pay_callback(
    State(state): State<AppState>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let pairs = query_pairs(query);
    let host = owned_host(&headers);
    respond(blocking(move || pay(&state, None, &pairs, host.as_deref())).await)
}

async fn pay_callback_for_username(
    State(state): State<AppState>,
    Path(username): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let pairs = query_pairs(query);
    let host = owned_host(&headers);
    respond(blocking(move || pay(&state, Some(&username), &pairs, host.as_deref())).await)
}

fn pay(
    state: &AppState,
    username: Option<&str>,
    pairs: &[(String, String)],
    host: Option<&str>,
) -> MintResult<Value> {
    if param(pairs, "nostr").is_some() {
        return Err(MintError::Reject(
            "Zaps are not offered for this address.".into(),
        ));
    }
    // a spend at a pay callback is only ever an internal transfer's POST
    if param(pairs, "k1").is_some() {
        return Err(MintError::Reject(
            "A k1 is only accepted in an internal transfer: a POST to a Lightning Address.".into(),
        ));
    }
    let amount = amount_param(pairs, "amount")?
        .ok_or_else(|| MintError::Reject("Missing amount.".into()))?;
    state.pay_callback(username, amount, param(pairs, "comment"), host)
}

/// `POST /p/cb`: the mint payRequest takes no note (LUD-26 transfers only
/// to a Lightning Address).
async fn transfer_to_mint() -> Response {
    respond(Err(MintError::Reject(
        "This is the mint payRequest: an internal transfer goes to a Lightning Address.".into(),
    )))
}

/// `POST /p/<username>`: LUD-26's internal transfer, `amount` and `k1` in
/// the body, and neither `p` nor `pr`.
async fn internal_transfer(
    State(state): State<AppState>,
    Path(username): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let pairs = body_pairs(&body);
    let host = owned_host(&headers);
    let result = blocking(move || {
        if param(&pairs, "p").is_some() || param(&pairs, "pr").is_some() {
            return Err(MintError::Reject(
                "An internal transfer carries no p and no pr.".into(),
            ));
        }
        let k1s = params(&pairs, "k1");
        let [k1] = k1s.as_slice() else {
            return Err(MintError::Reject(
                "An internal transfer spends exactly one k1.".into(),
            ));
        };
        let amount = amount_param(&pairs, "amount")?
            .ok_or_else(|| MintError::Reject("Missing amount.".into()))?;
        state.internal_transfer(&username, amount, k1, host.as_deref())
    })
    .await;
    no_store(respond(result))
}

async fn register_username(
    State(state): State<AppState>,
    Path(username): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let pairs = form_pairs(&body, query);
    let host = owned_host(&headers);
    respond(
        blocking(move || {
            state.register(
                &username,
                required(&pairs, "cx1")?,
                required(&pairs, "sig")?,
                param(&pairs, "npub"),
                host.as_deref(),
            )
        })
        .await,
    )
}

async fn update_username(
    State(state): State<AppState>,
    Path(username): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let pairs = form_pairs(&body, query);
    let host = owned_host(&headers);
    respond(
        blocking(move || {
            state.update(
                &username,
                required(&pairs, "cx1")?,
                required(&pairs, "sig")?,
                required(&pairs, "newsig")?,
                host.as_deref(),
            )
        })
        .await,
    )
}

async fn unregister_username(
    State(state): State<AppState>,
    Path(username): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let pairs = form_pairs(&body, query);
    let host = owned_host(&headers);
    respond(
        blocking(move || {
            required(&pairs, "sig")
                .and_then(|sig| state.unregister(&username, sig, host.as_deref()))
        })
        .await,
    )
}

async fn verify(State(state): State<AppState>, Path(token): Path<String>) -> Response {
    respond(blocking(move || state.verify(&token.to_ascii_lowercase())).await)
}

/// The withdraw endpoint and its callback carry spends: no cache, browser
/// or proxy may keep them (LUD-25).
fn no_store(mut response: Response) -> Response {
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response
}

async fn withdraw_request(
    State(state): State<AppState>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    // `amount` and `c` ride along on a note URL; they are ignored here
    let pairs = query_pairs(query);
    let host = owned_host(&headers);
    no_store(respond(
        blocking(move || {
            state.withdraw_request(param(&pairs, "k1"), param(&pairs, "p"), host.as_deref())
        })
        .await,
    ))
}

/// `GET /w/cb`: a melt, LUD-03's `k1` and `pr`. A swap sent by GET is
/// refused, its spends already in the URL.
async fn melt(
    State(state): State<AppState>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let pairs = query_pairs(query);
    let host = owned_host(&headers);
    let result = blocking(move || {
        let Some(pr) = param(&pairs, "pr") else {
            return Err(MintError::Reject(
                "A swap is a POST with its parameters in the body; a GET is a melt and needs pr."
                    .into(),
            ));
        };
        let k1s = params(&pairs, "k1");
        let [k1] = k1s.as_slice() else {
            return Err(MintError::Reject(
                "A melt spends exactly one k1 - merge first.".into(),
            ));
        };
        state.melt_request(k1, pr, host.as_deref())
    })
    .await;
    no_store(respond(result))
}

/// `POST /w/cb`: a swap, form-encoded: every `k1` to burn, a `p` per note
/// to mint, one fewer `amount` than `p`.
async fn swap(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let pairs = body_pairs(&body);
    let host = owned_host(&headers);
    let result = blocking(move || {
        if param(&pairs, "pr").is_some() {
            return Err(MintError::Reject(
                "A melt is a GET; a POST is a swap and carries no pr.".into(),
            ));
        }
        let amounts = params(&pairs, "amount")
            .iter()
            .map(|a| a.parse::<u64>())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| MintError::Reject("Invalid amount.".into()))?;
        state.swap(
            &params(&pairs, "k1"),
            &params(&pairs, "p"),
            &amounts,
            host.as_deref(),
        )
    })
    .await;
    no_store(respond(result))
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Two overlapping sheets: the copy button's icon.
const COPY_ICON: &str = "<svg viewBox=\"0 0 24 24\" fill=none stroke=currentColor stroke-width=2 \
     stroke-linecap=round stroke-linejoin=round aria-hidden=true><rect x=9 y=9 width=13 height=13 rx=\"2\"/>\
     <path d=\"M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1\"/></svg>";

/// A one-page frontend: the mint's Lightning Address and LNURL as a QR code,
/// and the node's connection strings.
async fn frontend(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let s = &state.settings;
    let (base, host) = s.public_base_url_and_host(request_host(&headers));
    let address = format!("{}@{host}", s.username);
    let lnurl =
        lnurlcash_core::to_bech32_lnurl(&format!("{base}/.well-known/lnurlp/{}", s.username))
            .map(|l| l.to_ascii_uppercase())
            .unwrap_or_default();
    let qr = qrcode::QrCode::new(format!("lightning:{lnurl}").as_bytes())
        .map(|code| {
            code.render::<qrcode::render::svg::Color>()
                .min_dimensions(240, 240)
                .dark_color(qrcode::render::svg::Color("#111"))
                .light_color(qrcode::render::svg::Color("#fff"))
                .build()
        })
        .unwrap_or_default();
    let blocking_state = state.clone();
    let (outstanding, uris) = tokio::task::spawn_blocking(move || {
        let outstanding = blocking_state
            .store
            .stats()
            .map_or(0, |st| st.outstanding_msat / 1000);
        (outstanding, blocking_state.ln.uris())
    })
    .await
    .unwrap_or_default();
    let node = if uris.is_empty() {
        String::new()
    } else {
        let rows: String = uris
            .iter()
            .map(|uri| {
                let uri = escape(uri);
                format!(
                    "<p class=uri><code>{uri}</code><button type=button class=copy \
                     data-copy=\"{uri}\" title=Copy aria-label=\"Copy connection string\">{COPY_ICON}</button></p>"
                )
            })
            .collect();
        format!("<h2>Connect to the node</h2>{rows}")
    };
    let mut fees = if s.has_fee() {
        format!("{} msat + {} ppm per mint", s.base_fee_msat, s.fee_ppm)
    } else {
        "none".into()
    };
    if s.address_fee() != 0 {
        fees = format!(
            "{fees} &middot; Address fee: {} msat per registration",
            s.address_fee()
        );
    }
    let sunset = if s.sunset_mint {
        "<p class=warn>This mint is winding down: minting and splitting are disabled.</p>"
    } else {
        ""
    };
    Html(format!(
        r#"<!doctype html><html lang=en><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1"><title>{title}</title>
<style>
:root{{color-scheme:light dark;--fg:#111;--bg:#fafafa;--muted:#666}}
@media (prefers-color-scheme:dark){{:root{{--fg:#eee;--bg:#161616;--muted:#999}}}}
body{{font:16px/1.5 system-ui,sans-serif;color:var(--fg);background:var(--bg);max-width:36rem;margin:2rem auto;padding:0 16px}}
.qr svg{{width:240px;height:240px;border-radius:8px}} code{{word-break:break-all}} .muted{{color:var(--muted)}} .warn{{color:#c33}}
h2{{font-size:1.1rem;margin-top:2rem}} .uri{{display:flex;gap:.5rem;align-items:flex-start}}
.copy{{flex:none;display:grid;place-items:center;width:2rem;height:2rem;padding:0;border:1px solid var(--muted);border-radius:6px;background:none;color:var(--fg);cursor:pointer}}
.copy svg{{width:1rem;height:1rem}} .copy.done{{border-color:#2a2;color:#2a2}}
</style></head><body>
<h1>{title}</h1><p>{description}</p>{sunset}
<p>Pay <b>{address}</b> from a wallet that can attach a LUD-12 comment to mint an
<a href="https://github.com/lnurl/luds/blob/luds/25.md">LNURLcash</a> bearer note.</p>
<div class=qr><a href="lightning:{lnurl}">{qr}</a></div>
<p><code>{lnurl}</code></p>
<p class=muted>Mint fee: {fees} &middot; Outstanding notes: {outstanding} sat</p>
{node}
<script>
document.addEventListener('click', async (e) => {{
  const b = e.target.closest('[data-copy]');
  if (!b) return;
  try {{
    await navigator.clipboard.writeText(b.dataset.copy);
    b.classList.add('done');
    b.title = 'Copied';
    setTimeout(() => {{ b.classList.remove('done'); b.title = 'Copy'; }}, 1500);
  }} catch {{
    getSelection().selectAllChildren(b.previousElementSibling);
  }}
}});
</script>
</body></html>"#,
        title = escape(&s.title),
        description = escape(&s.description),
    ))
    .into_response()
}

/// The protocol over HTTP, for everything that needs no Lightning: notes are
/// credited straight into the store, as a settled mint invoice would.
#[cfg(test)]
mod tests {
    use axum::{body::Body, http::Request};
    use http_body_util::BodyExt;
    use lnurlcash_core::{
        cash::{CashNode, derive_cash_root, derive_service_root},
        recoverable::{
            Cw1, LEGACY_PURPOSE_LIGHTNING_ADDRESS, cash_node_to_cx1, derive_note_pubkey,
            derive_share_node, encode_ck1, encode_cp1, encode_cw1, encode_cx1, encode_legacy_cx1,
            legacy_branch_node, legacy_cx1_of, legacy_derive_note_pubkey, sign_note_ownership,
        },
        signature::sign_address_proof,
        spend::{bearer_cw1, bearer_leaf, tapleaf_hash, taproot_tweak, taproot_tweak_secret_key},
    };
    use sha2::{Digest, Sha256};
    use tower::ServiceExt;

    use super::*;
    use crate::{
        db::NoteStore,
        ln::{Ln, Network},
        spend::{self, INVALID_K1, UNKNOWN_NOTE},
        state::test_settings,
    };

    /// The stand-in node key every test mint certifies with.
    const NODE_KEY: [u8; 32] = [9; 32];

    fn node() -> Ln {
        Ln::with_test_key(Network::Regtest, NODE_KEY)
    }

    fn app() -> AppState {
        app_with(test_settings())
    }

    fn app_with(settings: crate::state::Settings) -> AppState {
        AppState::new(
            settings,
            std::sync::Arc::new(NoteStore::in_memory().unwrap()),
            node(),
        )
    }

    /// A mint whose node issues invoices and melts: payments are handed over
    /// and stay in flight until the test settles or fails them, as the
    /// node's events would.
    fn melting_app(settings: crate::state::Settings, node_key: [u8; 32]) -> AppState {
        AppState::new(
            settings,
            std::sync::Arc::new(NoteStore::in_memory().unwrap()),
            Ln::with_test_payments(Network::Regtest, node_key),
        )
    }

    /// The time a certificate was signed at, if it certifies `h`'s note at
    /// `amount_msat` on mint.example by this mint's node.
    fn certified_at(state: &AppState, h: &str, amount_msat: u64, cs1: &Value) -> Option<u32> {
        lnurlcash_core::signature::verify_note_signature_hash(
            &spend::note_id_of_ref(h)?,
            "mint.example",
            amount_msat,
            cs1.as_str()?,
            &state.mint_pubkey()?,
        )
    }

    /// A request with an `application/x-www-form-urlencoded` body, as a
    /// swap, an internal transfer and LUD-26's registration send one.
    async fn form_at(state: &AppState, host: &str, method: &str, uri: &str, body: &str) -> Value {
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::HOST, host)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body.to_string()))
            .unwrap();
        let res = router(state.clone()).oneshot(req).await.unwrap();
        assert_eq!(res.status(), 200, "LUD-01: errors are 200s too");
        assert_eq!(
            res.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN],
            "*",
            "CORS on every answer, a POST's included"
        );
        let body = res.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&body).unwrap()
    }

    async fn form(state: &AppState, method: &str, uri: &str, body: &str) -> Value {
        form_at(state, "mint.example", method, uri, body).await
    }

    async fn post(state: &AppState, uri: &str, body: &str) -> Value {
        form(state, "POST", uri, body).await
    }

    async fn get(state: &AppState, uri: &str) -> Value {
        form(state, "GET", uri, "").await
    }

    fn reason(v: &Value) -> &str {
        assert_eq!(v["status"], "ERROR", "{v}");
        v["reason"].as_str().unwrap()
    }

    fn ok(v: &Value) {
        assert_eq!(v["status"], "OK", "{v}");
    }

    /// A bearer note: its spend (the preimage, hex) and its reference (`h`).
    fn bearer(seed: u8) -> (String, String) {
        let preimage = [seed; 32];
        (hex::encode(preimage), hex::encode(Sha256::digest(preimage)))
    }

    /// Credit the note `h` names with `amount_msat`, as a paid mint would.
    fn credit(state: &AppState, h: &str, amount_msat: u64) {
        let note_id = spend::note_id_of_ref(h).unwrap();
        let payment_hash = hex::encode(Sha256::digest(h.as_bytes()));
        state
            .store
            .create_mint(&payment_hash, "lnbcrt1", amount_msat, amount_msat, &note_id)
            .unwrap();
        state
            .store
            .settle_mint(&payment_hash, &|_, _| None)
            .unwrap();
    }

    async fn value_of(state: &AppState, k1: &str) -> Value {
        get(state, &format!("/w?k1={k1}")).await["maxWithdrawable"].clone()
    }

    /// A swap's form body: every `k1`, every `p`, and the amounts.
    fn swap(k1s: &[&str], ps: &[&str], amounts: &[u64]) -> String {
        let mut pairs: Vec<String> = k1s.iter().map(|k1| format!("k1={k1}")).collect();
        pairs.extend(ps.iter().map(|p| format!("p={p}")));
        pairs.extend(amounts.iter().map(|a| format!("amount={a}")));
        pairs.join("&")
    }

    /// A regtest invoice for `amount_msat` (or none) to payment hash
    /// `[seed; 32]`, by a node other than the mint's.
    fn regtest_invoice_for(seed: u8, amount_msat: Option<u64>) -> (String, String) {
        use ldk_node::{
            bitcoin::{
                hashes::{Hash, sha256},
                secp256k1::{Secp256k1, SecretKey},
            },
            lightning_invoice::{Currency, InvoiceBuilder},
            lightning_types::payment::PaymentSecret,
        };
        let key = SecretKey::from_slice(&[7; 32]).unwrap();
        let hash = sha256::Hash::from_byte_array([seed; 32]);
        let builder = InvoiceBuilder::new(Currency::Regtest)
            .description("Pay".into())
            .payment_hash(hash)
            .payment_secret(PaymentSecret([1; 32]))
            .current_timestamp()
            .min_final_cltv_expiry_delta(144);
        let invoice = match amount_msat {
            Some(amount) => builder
                .amount_milli_satoshis(amount)
                .build_signed(|m| Secp256k1::new().sign_ecdsa_recoverable(m, &key)),
            None => builder.build_signed(|m| Secp256k1::new().sign_ecdsa_recoverable(m, &key)),
        }
        .unwrap();
        (invoice.to_string(), hex::encode([seed; 32]))
    }

    fn regtest_invoice(seed: u8, amount_msat: u64) -> (String, String) {
        regtest_invoice_for(seed, Some(amount_msat))
    }

    fn payment_hash_of(state: &AppState, pr: &str) -> String {
        state.ln.decode_invoice(pr).unwrap().payment_hash
    }

    #[tokio::test]
    async fn the_informational_request_never_burns() {
        let state = app();
        let (k1, h) = bearer(1);
        credit(&state, &h, 50_000);
        for _ in 0..2 {
            let v = get(&state, &format!("/w?k1={k1}&amount=999")).await;
            assert_eq!(v["tag"], "withdrawRequest");
            assert_eq!(v["k1"], k1, "echoes the secret it was queried with");
            assert_eq!(v["maxWithdrawable"], 50_000);
            assert_eq!(v["minWithdrawable"], 50_000);
            assert_eq!(v["callback"], "https://mint.example/w/cb");
            assert_eq!(v["payLink"], "https://mint.example/.well-known/lnurlp/mint");
            // every LNURLcash field in one lnurlcash object (luds 3751008)
            let cash = &v["lnurlcash"];
            assert_eq!(cash["mintPubkey"].as_str(), state.mint_pubkey().as_deref());
            assert_eq!(cash["fees"], json!({"base_msat": 1000, "ppm": 2000}));
            assert!(v.get("mintPubkey").is_none() && v.get("c").is_none());
            // timed (LUD-25): signed now, never ahead of the mint's clock
            let t = certified_at(&state, &h, 50_000, &cash["c"]).expect("certified");
            assert!(u64::from(t) <= crate::db::now() && u64::from(t) + 60 > crate::db::now());
        }
        let v = get(&state, &format!("/w?p={h}")).await;
        assert_eq!(v["maxWithdrawable"], 50_000);
        assert!(v.get("k1").is_none());
        // LUD-25's fixed reason for a note never credited, by k1 or by p
        let (k1x, hx) = bearer(7);
        assert_eq!(
            reason(&get(&state, &format!("/w?k1={k1x}")).await),
            UNKNOWN_NOTE
        );
        assert_eq!(
            reason(&get(&state, &format!("/w?p={hx}")).await),
            UNKNOWN_NOTE
        );
        // what is no spend, or no note, names none: free text
        assert_eq!(reason(&get(&state, "/w?k1=00").await), INVALID_K1);
        assert_eq!(reason(&get(&state, "/w?p=00").await), "Invalid p.");
    }

    /// A note with a msat remainder offers a melt from its value rounded
    /// down to whole satoshis (luds b071263).
    #[tokio::test]
    async fn a_msat_remainder_melts_from_whole_satoshis() {
        let state = melting_app(test_settings(), NODE_KEY);
        let (k1, h) = bearer(1);
        credit(&state, &h, 98_800);
        let v = get(&state, &format!("/w?p={h}")).await;
        assert_eq!(
            (v["minWithdrawable"].as_u64(), v["maxWithdrawable"].as_u64()),
            (Some(98_000), Some(98_800))
        );
        for amount in [97_999, 98_801] {
            let (pr, _) = regtest_invoice(amount as u8, amount);
            let v = get(&state, &format!("/w/cb?k1={k1}&pr={pr}")).await;
            assert_eq!(
                reason(&v),
                "Invoice must be for 98000 to 98800 msat, or amountless."
            );
        }
        assert_eq!(value_of(&state, &k1).await, 98_800);
        // an amountless pr is paid the value
        let (pr, _) = regtest_invoice_for(50, None);
        ok(&get(&state, &format!("/w/cb?k1={k1}&pr={pr}")).await);
        assert_eq!(value_of(&state, &k1).await, 0);
    }

    /// The withdraw endpoint and its callback carry spends: nothing may
    /// cache them (LUD-25).
    #[tokio::test]
    async fn spends_are_never_cached() {
        let state = app();
        for (method, uri) in [
            ("GET", "/w?k1=00"),
            ("GET", "/w/cb?k1=00"),
            ("POST", "/w/cb"),
        ] {
            let req = Request::builder()
                .method(method)
                .uri(uri)
                .header(header::HOST, "mint.example")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from("k1=00&p=00"))
                .unwrap();
            let res = router(state.clone()).oneshot(req).await.unwrap();
            assert_eq!(res.headers()[header::CACHE_CONTROL], "no-store", "{uri}");
        }
    }

    /// A swap is a POST, a melt a GET: neither is taken for the other.
    #[tokio::test]
    async fn a_swap_by_get_and_a_melt_by_post_are_refused() {
        let state = melting_app(test_settings(), NODE_KEY);
        let (k1, h) = bearer(1);
        let (_, hb) = bearer(2);
        credit(&state, &h, 50_000);
        let v = get(&state, &format!("/w/cb?k1={k1}&p={hb}")).await;
        assert!(reason(&v).starts_with("A swap is a POST"));
        let (pr, _) = regtest_invoice(40, 50_000);
        let v = post(&state, "/w/cb", &format!("k1={k1}&pr={pr}")).await;
        assert!(reason(&v).starts_with("A melt is a GET"));
        // nor are a swap's spends read from its URL
        let v = post(&state, &format!("/w/cb?k1={k1}&p={hb}"), "").await;
        assert_eq!(reason(&v), "missing k1");
        assert_eq!(value_of(&state, &k1).await, 50_000);
    }

    #[tokio::test]
    async fn rotate_burns_and_answers_a_retry_with_the_same_result() {
        let state = app();
        let (k1, h) = bearer(1);
        let (k1b, hb) = bearer(2);
        credit(&state, &h, 50_000);
        let body = swap(&[&k1], &[&hb], &[]);
        let first = post(&state, "/w/cb", &body).await;
        ok(&first);
        assert!(certified_at(&state, &hb, 50_000, &first["c"][0]).is_some());
        assert_eq!(value_of(&state, &k1b).await, 50_000);
        // the same request again is the same rotate, not a double spend,
        // and its output certified again
        let retry = post(&state, "/w/cb", &body).await;
        ok(&retry);
        assert!(certified_at(&state, &hb, 50_000, &retry["c"][0]).is_some());
        assert_eq!(value_of(&state, &k1b).await, 50_000);
        // into anything else, the burned note is gone: LUD-25 answers a
        // burned note "already in use", which LUD-26 recovery counts as used
        let (_, hc) = bearer(3);
        let again = post(&state, "/w/cb", &swap(&[&k1], &[&hc], &[])).await;
        assert_eq!(reason(&again), "already in use");
        // at the informational GET it is still a note, worth 0, uncertified
        for uri in [format!("/w?k1={k1}"), format!("/w?p={h}")] {
            let v = get(&state, &uri).await;
            assert_eq!(v["tag"], "withdrawRequest", "{uri}");
            assert_eq!(
                (v["minWithdrawable"].as_u64(), v["maxWithdrawable"].as_u64()),
                (Some(0), Some(0))
            );
            assert!(v["lnurlcash"].get("c").is_none(), "{uri}");
            assert!(v["payLink"].is_string() && v["lnurlcash"]["mintPubkey"].is_string());
        }
    }

    /// Swaps are free and in whole msat: each `p` but the last worth its
    /// `amount`, the last the rest (luds 67fbf61).
    #[tokio::test]
    async fn a_swap_splits_free_into_any_number_of_msat_notes() {
        let state = app();
        let (k1, h) = bearer(1);
        let (k1a, ha) = bearer(2);
        let (k1b, hb) = bearer(3);
        let (k1c, hc) = bearer(4);
        credit(&state, &h, 50_000);
        let v = post(
            &state,
            "/w/cb",
            &swap(&[&k1], &[&ha, &hb, &hc], &[20_000, 1500]),
        )
        .await;
        ok(&v);
        assert_eq!(value_of(&state, &k1a).await, 20_000);
        assert_eq!(value_of(&state, &k1b).await, 1500);
        assert_eq!(value_of(&state, &k1c).await, 28_500);
        let c = v["c"].as_array().unwrap();
        assert_eq!(c.len(), 3, "one certificate per p, in order");
        assert!(certified_at(&state, &ha, 20_000, &c[0]).is_some());
        assert!(certified_at(&state, &hb, 1500, &c[1]).is_some());
        assert!(certified_at(&state, &hc, 28_500, &c[2]).is_some());
        // and merge back, free, to the msat
        let (k1d, hd) = bearer(5);
        ok(&post(&state, "/w/cb", &swap(&[&k1a, &k1b, &k1c], &[&hd], &[])).await);
        assert_eq!(value_of(&state, &k1d).await, 50_000);
    }

    #[tokio::test]
    async fn swap_bounds() {
        let state = app_with(crate::state::Settings {
            max_k1s: 3,
            ..test_settings()
        });
        let (k1, h) = bearer(1);
        let (_, ha) = bearer(2);
        let (_, hb) = bearer(3);
        let (_, hc) = bearer(4);
        let (_, hd) = bearer(5);
        credit(&state, &h, 50_000);
        let at = |amounts: &[u64]| swap(&[&k1], &[&ha, &hb], amounts);
        // the last p is worth at least 1000 msat
        assert_eq!(
            reason(&post(&state, "/w/cb", &at(&[49_001])).await),
            "insufficient value"
        );
        assert_eq!(
            reason(&post(&state, "/w/cb", &at(&[50_000])).await),
            "insufficient value"
        );
        assert_eq!(
            reason(&post(&state, "/w/cb", &at(&[60_000])).await),
            "insufficient value"
        );
        // one fewer amount than p, each positive
        for amounts in [&[][..], &[1000, 1000][..]] {
            let v = post(&state, "/w/cb", &at(amounts)).await;
            assert!(
                reason(&v).starts_with("a swap carries one fewer amount"),
                "{v}"
            );
        }
        assert_eq!(
            reason(&post(&state, "/w/cb", &at(&[0])).await),
            "amount must be a positive whole number of msat."
        );
        assert_eq!(
            reason(
                &post(
                    &state,
                    "/w/cb",
                    &format!("k1={k1}&p={ha}&p={hb}&amount=1.5")
                )
                .await
            ),
            "Invalid amount."
        );
        assert_eq!(
            reason(&post(&state, "/w/cb", &format!("k1={k1}")).await),
            "missing p"
        );
        // LUD-25's fixed reasons past this mint's limits
        let v = post(
            &state,
            "/w/cb",
            &swap(&[&k1], &[&ha, &hb, &hc, &hd], &[1000, 1000, 1000]),
        )
        .await;
        assert_eq!(reason(&v), "too many p");
        let v = post(&state, "/w/cb", &swap(&[&k1, &k1, &k1, &k1], &[&ha], &[])).await;
        assert_eq!(reason(&v), "too many k1");
        // nothing above burned anything
        assert_eq!(value_of(&state, &k1).await, 50_000);
    }

    #[tokio::test]
    async fn one_bad_k1_and_nothing_happens() {
        let state = app();
        let (k1a, ha) = bearer(1);
        let (k1b, _) = bearer(2);
        let (_, hc) = bearer(3);
        credit(&state, &ha, 30_000);
        let v = post(&state, "/w/cb", &swap(&[&k1a, &k1b], &[&hc], &[])).await;
        assert_eq!(reason(&v), UNKNOWN_NOTE);
        assert_eq!(value_of(&state, &k1a).await, 30_000);
        // a spend that opens nothing, at another mint's domain: free text
        let secret = [5u8; 32];
        let here = encode_ck1(&sign_note_ownership(&secret, "mint.example").unwrap());
        let q: [u8; 32] = hex::decode(spend::parse(&here).unwrap().note_id)
            .unwrap()
            .try_into()
            .unwrap();
        credit(&state, &encode_cp1(&q), 30_000);
        let elsewhere = encode_ck1(&sign_note_ownership(&secret, "other.example").unwrap());
        let v = post(&state, "/w/cb", &swap(&[&k1a, &elsewhere], &[&hc], &[])).await;
        assert_eq!(reason(&v), INVALID_K1);
        assert_eq!(value_of(&state, &k1a).await, 30_000);
    }

    const SAME_NOTE: &str = "the same note is spent twice";

    /// Notes are compared as the `Q` they decode to, never as raw strings.
    #[tokio::test]
    async fn one_note_spent_twice_is_no_merge() {
        let state = app();
        let (k1a, ha) = bearer(1);
        let (k1b, hb) = bearer(2);
        let (_, hc) = bearer(3);
        credit(&state, &ha, 30_000);
        credit(&state, &hb, 20_000);
        // the same string twice
        let v = post(&state, "/w/cb", &swap(&[&k1a, &k1a], &[&hc], &[])).await;
        assert_eq!(reason(&v), SAME_NOTE);
        // a hex preimage and its cw1, alongside a real second note
        let cw1a = encode_cw1(&bearer_cw1(&[1; 32]).unwrap()).unwrap();
        let v = post(&state, "/w/cb", &swap(&[&k1a, &k1b, &cw1a], &[&hc], &[])).await;
        assert_eq!(reason(&v), SAME_NOTE);
        // and as a split
        let (_, hd) = bearer(4);
        let v = post(&state, "/w/cb", &swap(&[&cw1a, &k1a], &[&hc, &hd], &[1000])).await;
        assert_eq!(reason(&v), SAME_NOTE);
        // nothing was burned
        assert_eq!(value_of(&state, &k1a).await, 30_000);
        assert_eq!(value_of(&state, &k1b).await, 20_000);
        ok(&post(&state, "/w/cb", &swap(&[&k1a, &k1b], &[&hc], &[])).await);
    }

    /// A key with a script tree: its `ck1` (tweaked key path) and its `cw1`
    /// (the leaf) are two valid spends of one `Q`.
    #[tokio::test]
    async fn a_ck1_and_a_cw1_of_one_note_are_no_merge() {
        let state = app();
        let internal_sk = [21u8; 32];
        let preimage = [22u8; 32];
        let internal = secp256k1::Keypair::from_secret_bytes(internal_sk)
            .unwrap()
            .x_only_public_key()
            .0
            .to_byte_array();
        let leaf = bearer_leaf(&Sha256::digest(preimage).into());
        let root = tapleaf_hash(&leaf, 0xc0);
        let tweak = taproot_tweak(&internal, &root).unwrap();
        let q = encode_cp1(&tweak.output_key);
        let tweaked_sk = taproot_tweak_secret_key(&internal_sk, &root).unwrap();
        let ck1 = encode_ck1(&sign_note_ownership(&tweaked_sk, "mint.example").unwrap());
        let mut control_block = vec![0xc0 | tweak.parity];
        control_block.extend_from_slice(&internal);
        let cw1 = encode_cw1(&Cw1 {
            locktime: 0,
            sequence: 0xffff_ffff,
            script: leaf.to_vec(),
            control_block,
            witness: vec![preimage.to_vec()],
        })
        .unwrap();
        credit(&state, &q, 30_000);
        // each opens the note on its own
        assert_eq!(value_of(&state, &ck1).await, 30_000);
        assert_eq!(value_of(&state, &cw1).await, 30_000);

        let (k1b, hb) = bearer(2);
        let (k1c, hc) = bearer(3);
        credit(&state, &hb, 20_000);
        for k1s in [
            vec![ck1.as_str(), cw1.as_str()],
            vec![cw1.as_str(), k1b.as_str(), ck1.as_str()],
            vec![ck1.as_str(), ck1.as_str()],
        ] {
            let v = post(&state, "/w/cb", &swap(&k1s, &[&hc], &[])).await;
            assert_eq!(reason(&v), SAME_NOTE, "{k1s:?}");
        }
        assert_eq!(value_of(&state, &ck1).await, 30_000);
        assert_eq!(value_of(&state, &k1b).await, 20_000);
        // a plain hex preimage and a ck1 are two notes: they merge, free
        ok(&post(&state, "/w/cb", &swap(&[&k1b, &ck1], &[&hc], &[])).await);
        assert_eq!(value_of(&state, &k1c).await, 30_000 + 20_000);
        assert_eq!(value_of(&state, &cw1).await, 0);
    }

    #[tokio::test]
    async fn every_p_is_its_own_note() {
        let state = app();
        let (k1, h) = bearer(1);
        let (_, ha) = bearer(2);
        let (_, hb) = bearer(3);
        credit(&state, &h, 50_000);
        let q: [u8; 32] = hex::decode(spend::note_id_of_ref(&ha).unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let cp1 = encode_cp1(&q);
        for ps in [
            [ha.as_str(), &hb, &ha],
            [ha.as_str(), &cp1, &hb],
            [cp1.as_str(), &hb, &ha],
        ] {
            let v = post(&state, "/w/cb", &swap(&[&k1], &ps, &[1000, 1000])).await;
            assert_eq!(reason(&v), "two p are the same note");
        }
        assert_eq!(value_of(&state, &k1).await, 50_000);
    }

    /// A swap's `p` is answered by its state, as a mint `comment` is.
    #[tokio::test]
    async fn outputs_must_be_unknown() {
        let state = melting_app(test_settings(), NODE_KEY);
        let (k1a, ha) = bearer(1);
        let (_, hb) = bearer(2);
        credit(&state, &ha, 30_000);
        credit(&state, &hb, 30_000);
        // outstanding
        let v = post(&state, "/w/cb", &swap(&[&k1a], &[&hb], &[])).await;
        assert_eq!(reason(&v), "already in use");
        // named by an open mint invoice
        let (_, hc) = bearer(3);
        ok_invoice(&get(&state, &format!("/p/cb?amount=20000&comment={hc}")).await);
        let v = post(&state, "/w/cb", &swap(&[&k1a], &[&hc], &[])).await;
        assert_eq!(reason(&v), "pending");
        assert_eq!(value_of(&state, &k1a).await, 30_000);
    }

    fn ok_invoice(v: &Value) -> &str {
        assert!(v.get("status").is_none(), "{v}");
        v["pr"].as_str().unwrap()
    }

    #[tokio::test]
    async fn sunset_refuses_splits_but_not_rotates() {
        let state = app_with(crate::state::Settings {
            sunset_mint: true,
            ..test_settings()
        });
        let (k1, h) = bearer(1);
        let (_, ha) = bearer(2);
        let (_, hb) = bearer(3);
        credit(&state, &h, 50_000);
        let v = post(&state, "/w/cb", &swap(&[&k1], &[&ha, &hb], &[1000])).await;
        assert!(reason(&v).contains("sunsetting"));
        let v = get(&state, &format!("/p/cb?amount=20000&comment={ha}")).await;
        assert!(reason(&v).contains("sunsetting"));
        ok(&post(&state, "/w/cb", &swap(&[&k1], &[&ha], &[])).await);
    }

    #[tokio::test]
    async fn no_node_no_mint_and_no_melt_and_no_reservation() {
        let state = app();
        let (k1, h) = bearer(1);
        let (_, hb) = bearer(2);
        credit(&state, &h, 50_000);
        let v = get(&state, &format!("/p/cb?amount=20000&comment={hb}")).await;
        assert_eq!(reason(&v), "Minting is temporarily unavailable.");
        let v = get(&state, &format!("/w/cb?k1={k1}&pr=lnbcrt1")).await;
        assert_eq!(reason(&v), "Melting is temporarily unavailable.");
        // the note was never reserved
        assert_eq!(value_of(&state, &k1).await, 50_000);
        let v = get(&state, &format!("/w/cb?k1={k1}&k1={k1}&pr=lnbcrt1")).await;
        assert!(reason(&v).starts_with("A melt spends exactly one k1"));
    }

    #[tokio::test]
    async fn the_fixed_identity_answers_to_its_name_and_to_underscore() {
        let state = app();
        for name in ["mint", "MINT", "_"] {
            let v = get(&state, &format!("/.well-known/lnurlp/{name}")).await;
            assert_eq!(v["tag"], "payRequest");
            assert_eq!(v["callback"], "https://mint.example/p/cb");
            assert_eq!(v["commentAllowed"], 64);
            assert_eq!(
                v["lnurlcash"],
                json!({
                    "withdrawLink": "https://mint.example/w",
                    "mintPubkey": state.mint_pubkey(),
                    "fees": {"base_msat": 1000, "ppm": 2000},
                })
            );
            assert!(v.get("withdrawLink").is_none() && v.get("mintPubkey").is_none());
            // the Mint fees token is gone (luds 3751008)
            assert!(!v["metadata"].as_str().unwrap().contains("Mint fees"));
        }
        let v = get(&state, "/.well-known/lnurlp/nobody").await;
        assert_eq!(reason(&v), "unknown user");
    }

    /// Every mint invoice quotes its credit; the same request again is a
    /// retry, answered with the same invoice, and its `Q` is pending until
    /// it is paid (luds 67fbf61).
    #[tokio::test]
    async fn a_mint_invoice_quotes_its_credit_and_holds_its_note_pending() {
        let state = melting_app(test_settings(), NODE_KEY);
        let (k1, h) = bearer(1);
        let uri = format!("/p/cb?amount=100000&comment={h}");
        let v = get(&state, &uri).await;
        let pr = ok_invoice(&v).to_string();
        // 100000 - 1000 - 0.2%, in whole msat
        assert_eq!(v["lnurlcash"], json!({"credit": 98_800}));
        let hash = payment_hash_of(&state, &pr);
        let verify = v["verify"].as_str().unwrap();
        assert!(verify.starts_with("https://mint.example/verify/") && !verify.contains(&hash));
        // a retry: the same invoice, the same verify
        assert_eq!(get(&state, &uri).await, v);
        // its Q is pending: another amount, a swap's p, the GET
        let v2 = get(&state, &format!("/p/cb?amount=200000&comment={h}")).await;
        assert_eq!(reason(&v2), "pending");
        let w = get(&state, &format!("/w?p={h}")).await;
        assert_eq!(w["maxWithdrawable"], 0);
        assert!(w["lnurlcash"].get("c").is_none());
        let (k1x, hx) = bearer(9);
        credit(&state, &hx, 5000);
        let s = post(&state, "/w/cb", &swap(&[&k1x], &[&h], &[])).await;
        assert_eq!(reason(&s), "pending");
        // a spend of it is pending too, never "unknown note"
        let m = get(&state, &format!("/w/cb?k1={k1}&pr={pr}")).await;
        assert_eq!(reason(&m), "pending");

        // paid: worth the quote, and named again it is in use
        state.store.settle_mint(&hash, &|_, _| None).unwrap();
        assert_eq!(value_of(&state, &k1).await, 98_800);
        assert_eq!(reason(&get(&state, &uri).await), "already in use");
    }

    #[tokio::test]
    async fn a_mint_under_1000_msat_is_insufficient_value() {
        let state = melting_app(test_settings(), NODE_KEY);
        let (_, h) = bearer(1);
        // 1999 - 1000 - 3 = 996 msat: refused before any invoice exists,
        // with the fixed reason, below minSendable or not
        let v = get(&state, &format!("/p/cb?amount=1999&comment={h}")).await;
        assert_eq!(reason(&v), "insufficient value");
        let v = get(&state, &format!("/p/cb?amount=5000&comment={h}")).await;
        assert_eq!(reason(&v), "Amount too low.");
        assert_eq!(
            reason(&get(&state, &format!("/w?p={h}")).await),
            UNKNOWN_NOTE
        );
    }

    /// A spend at a pay callback is only an internal transfer's POST.
    #[tokio::test]
    async fn a_pay_callback_takes_no_k1() {
        let state = melting_app(test_settings(), NODE_KEY);
        let (k1, h) = bearer(1);
        credit(&state, &h, 50_000);
        let (_, hb) = bearer(2);
        let v = get(&state, &format!("/p/cb?amount=50000&comment={hb}&k1={k1}")).await;
        assert!(reason(&v).starts_with("A k1 is only accepted"));
        let v = post(&state, "/p/cb", &format!("amount=50000&k1={k1}")).await;
        assert!(reason(&v).starts_with("This is the mint payRequest"));
        assert_eq!(value_of(&state, &k1).await, 50_000);
    }

    /// A wallet's LUD-26 tree at mint.example: its root `S`, and its shares.
    fn service_root() -> CashNode {
        derive_service_root(&derive_cash_root(&[7; 32]).unwrap(), "mint.example").unwrap()
    }

    fn share(n: u32) -> (CashNode, String) {
        let node = derive_share_node(&service_root(), 0, n).unwrap();
        let cx1 = encode_cx1(&cash_node_to_cx1(&node).unwrap());
        (node, cx1)
    }

    /// A proof, or for a username no proof can name, a signature of nothing.
    fn proof(key: &CashNode, action: &str, username: &str, cx1: Option<&str>) -> String {
        sign_address_proof(&key.private_key, action, "mint.example", username, cx1)
            .map_or_else(|_| "00".repeat(64), hex::encode)
    }

    async fn register(state: &AppState, username: &str, n: u32) -> Value {
        let (key, cx1) = share(n);
        let sig = proof(&key, "register", &username.to_lowercase(), Some(&cx1));
        post(
            state,
            &format!("/.well-known/lnurlp/{username}"),
            &format!("cx1={cx1}&sig={sig}"),
        )
        .await
    }

    async fn check(state: &AppState, n: u32) -> Value {
        get(
            state,
            &format!("/.well-known/lnurlp/mint?cx1={}", share(n).1),
        )
        .await
    }

    #[tokio::test]
    async fn a_share_registers_at_its_address_and_never_twice() {
        let state = app();
        let (key0, cx1_0) = share(0);
        let npub = "npub10elfcs4fr0l0r8af98jlmgdh9c8tcxjvz9qkw038js35mp4dma8qzvjptg";
        let uri = "/.well-known/lnurlp/alice";
        assert_eq!(reason(&check(&state, 0).await), "unknown cx1");

        // a proof for another action, username or cx1 proves nothing
        for sig in [
            proof(&key0, "unregister", "alice", None),
            proof(&key0, "register", "bob", Some(&cx1_0)),
            proof(&key0, "register", "alice", Some(&share(1).1)),
        ] {
            let bad = post(&state, uri, &format!("cx1={cx1_0}&sig={sig}")).await;
            assert_eq!(reason(&bad), "Invalid ownership signature.");
        }
        let sig = proof(&key0, "register", "alice", Some(&cx1_0));
        let body = format!("cx1={cx1_0}&sig={sig}&npub={npub}");
        ok(&post(&state, uri, &body).await);
        // the same registration again is a retry
        ok(&post(&state, uri, &body).await);
        assert_eq!(
            check(&state, 0).await,
            json!({"status": "OK", "username": "alice"})
        );

        // an ordinary Lightning Address carrying the mint's lnurlcash
        // object: no comment, so no mint payRequest, and a +tag lands on
        // the same share
        let mint = get(&state, "/.well-known/lnurlp/mint").await;
        for name in ["Alice", "alice+coffee"] {
            let v = get(&state, &format!("/.well-known/lnurlp/{name}")).await;
            assert_eq!(v["callback"], "https://mint.example/p/alice", "{name}");
            assert_eq!(v["lnurlcash"], mint["lnurlcash"]);
            assert!(v.get("commentAllowed").is_none());
            let metadata = v["metadata"].as_str().unwrap();
            assert!(!metadata.contains("cx1") && !metadata.contains("Mint fees"));
        }
        let v = get(&state, "/.well-known/nostr.json?name=alice").await;
        assert_eq!(
            v["names"]["alice"],
            "7e7e9c42a91bfef19fa929e5fda1b72e0ebc1a4c1141673e2794234d86addf4e"
        );

        // never overwritten, and a share is never registered twice: a used
        // share is answered before a taken username
        assert_eq!(
            reason(&register(&state, "alice", 1).await),
            "already registered"
        );
        assert_eq!(
            reason(&register(&state, "bob", 0).await),
            "cx1 already used"
        );
        // mint@ and _@ are the mint's own payRequest, + is never in a
        // username, and a LUD-16 username is lowercase as it stands
        for name in ["mint", "_", "a+b", "Carol"] {
            assert_eq!(
                reason(&register(&state, name, 2).await),
                "Invalid or reserved username.",
                "{name}"
            );
        }
    }

    #[tokio::test]
    async fn a_put_moves_the_address_and_a_delete_frees_it() {
        let state = app();
        ok(&register(&state, "alice", 0).await);
        let (key0, cx1_0) = share(0);
        let (key1, cx1_1) = share(1);
        let uri = "/.well-known/lnurlp/alice";
        let update = |sig: &str, newsig: &str| format!("cx1={cx1_1}&sig={sig}&newsig={newsig}");

        let newsig = proof(&key1, "register", "alice", Some(&cx1_1));
        // the key on file must sign the update, over the new cx1
        for sig in [
            proof(&key1, "update", "alice", Some(&cx1_1)),
            proof(&key0, "update", "alice", Some(&share(2).1)),
        ] {
            let v = form(&state, "PUT", uri, &update(&sig, &newsig)).await;
            assert_eq!(reason(&v), "Invalid ownership signature.");
        }
        let sig = proof(&key0, "update", "alice", Some(&cx1_1));
        // and the new share its own register message
        let v = form(&state, "PUT", uri, &update(&sig, &sig)).await;
        assert_eq!(reason(&v), "Invalid ownership signature.");
        ok(&form(&state, "PUT", uri, &update(&sig, &newsig)).await);
        // the same update again is a retry
        ok(&form(&state, "PUT", uri, &update(&sig, &newsig)).await);
        assert_eq!(check(&state, 1).await["username"], "alice");
        assert_eq!(reason(&check(&state, 0).await), "cx1 already used");
        let v = form(
            &state,
            "PUT",
            "/.well-known/lnurlp/bob",
            &update(&sig, &newsig),
        )
        .await;
        assert_eq!(reason(&v), "unknown user");
        // and never back to a share it held before
        let back = format!(
            "cx1={cx1_0}&sig={}&newsig={}",
            proof(&key1, "update", "alice", Some(&cx1_0)),
            proof(&key0, "register", "alice", Some(&cx1_0))
        );
        assert_eq!(
            reason(&form(&state, "PUT", uri, &back).await),
            "cx1 already used"
        );

        // only the key now on file frees it
        let old = proof(&key0, "unregister", "alice", None);
        assert_eq!(
            reason(&form(&state, "DELETE", uri, &format!("sig={old}")).await),
            "Invalid ownership signature."
        );
        let sig = proof(&key1, "unregister", "alice", None);
        ok(&form(&state, "DELETE", uri, &format!("sig={sig}")).await);
        // a retried DELETE finds it free
        assert_eq!(
            reason(&form(&state, "DELETE", uri, &format!("sig={sig}")).await),
            "unknown user"
        );
        assert_eq!(reason(&get(&state, uri).await), "unknown user");
        assert_eq!(
            get(&state, "/.well-known/nostr.json?name=alice").await["names"],
            json!({})
        );
        // free again, but neither share can be registered a second time
        assert_eq!(
            reason(&register(&state, "alice", 0).await),
            "cx1 already used"
        );
        assert_eq!(
            reason(&register(&state, "alice", 1).await),
            "cx1 already used"
        );
        assert_eq!(reason(&check(&state, 1).await), "cx1 already used");
        ok(&register(&state, "alice", 2).await);
    }

    #[tokio::test]
    async fn an_address_fee_holds_the_username_until_it_is_paid() {
        let no_node = app_with(crate::state::Settings {
            address_fee_msat: 21_000,
            ..test_settings()
        });
        // no node, no invoice: nothing is held
        assert_eq!(
            reason(&register(&no_node, "alice", 0).await),
            "Registration is temporarily unavailable."
        );
        assert!(!no_node.store.username_taken("alice").unwrap());

        let state = melting_app(
            crate::state::Settings {
                address_fee_msat: 21_000,
                ..test_settings()
            },
            NODE_KEY,
        );
        // no fee is advertised in advance: the pr is the quote (luds 67fbf61)
        let mint = get(&state, "/.well-known/lnurlp/mint").await;
        assert_eq!(
            mint["lnurlcash"]["fees"],
            json!({"base_msat": 1000, "ppm": 2000})
        );
        let held = register(&state, "alice", 0).await;
        ok(&held);
        let pr = held["pr"].as_str().unwrap().to_string();
        assert_eq!(
            state.ln.decode_invoice(&pr).unwrap().amount_msat,
            Some(21_000)
        );
        let hash = payment_hash_of(&state, &pr);
        // a retry gets the same pr, and the check names the held username
        assert_eq!(register(&state, "alice", 0).await, held);
        assert_eq!(check(&state, 0).await["username"], "alice");
        // not published, and nobody else gets it or its share meanwhile
        assert_eq!(
            reason(&register(&state, "alice", 2).await),
            "already registered"
        );
        assert_eq!(
            reason(&register(&state, "bob", 0).await),
            "cx1 already used"
        );
        let uri = "/.well-known/lnurlp/alice";
        assert_eq!(reason(&get(&state, uri).await), "unknown user");
        // held is no registration: PUT and DELETE answer unknown user
        let (key0, _) = share(0);
        let del = format!("sig={}", proof(&key0, "unregister", "alice", None));
        assert_eq!(
            reason(&form(&state, "DELETE", uri, &del).await),
            "unknown user"
        );
        assert!(
            state.store.username_taken("alice").unwrap(),
            "no hold released"
        );
        let (k1, h) = bearer(1);
        credit(&state, &h, 21_000);
        let transfer = format!("amount=21000&k1={k1}");
        assert_eq!(
            reason(&post(&state, "/p/alice", &transfer).await),
            "unknown user"
        );

        // a note of another value does not pay it
        let (k1b, hb) = bearer(2);
        credit(&state, &hb, 20_000);
        let v = get(&state, &format!("/w/cb?k1={k1b}&pr={pr}")).await;
        assert_eq!(reason(&v), "Invoice must be for 20000 msat, or amountless.");
        assert_eq!(value_of(&state, &k1b).await, 20_000);

        // melting a note into it pays it here, with no payment leaving
        let v = get(&state, &format!("/w/cb?k1={k1}&pr={pr}")).await;
        ok(&v);
        // an unguessable verify, never the payment hash (LUD-25)
        let verify = v["verify"].as_str().unwrap().to_string();
        assert!(verify.starts_with("https://mint.example/verify/") && !verify.contains(&hash));
        assert_eq!(value_of(&state, &k1).await, 0);
        // a retry is the same melt: the same verify, nothing burned twice
        assert_eq!(get(&state, &format!("/w/cb?k1={k1}&pr={pr}")).await, v);
        assert_eq!(
            get(&state, uri).await["callback"],
            "https://mint.example/p/alice"
        );
        assert_eq!(register(&state, "alice", 0).await, json!({"status": "OK"}));
        let v = get(&state, verify.trim_start_matches("https://mint.example")).await;
        assert_eq!(
            (v["settled"].as_bool(), v["pr"].as_str()),
            (Some(true), Some(pr.as_str()))
        );
        assert_eq!(
            reason(&get(&state, &format!("/verify/{hash}")).await),
            "Not found"
        );
        // paid once
        let (k1c, hc) = bearer(3);
        credit(&state, &hc, 21_000);
        let v = get(&state, &format!("/w/cb?k1={k1c}&pr={pr}")).await;
        assert_eq!(reason(&v), "address fee invoice already paid or expired");
        assert_eq!(value_of(&state, &k1c).await, 21_000);
    }

    #[tokio::test]
    async fn a_browser_wallet_gets_its_preflight() {
        let req = Request::builder()
            .method("OPTIONS")
            .uri("/.well-known/lnurlp/alice")
            .body(Body::empty())
            .unwrap();
        let res = router(app()).oneshot(req).await.unwrap();
        let headers = res.headers();
        assert_eq!(headers[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
        let methods = headers[header::ACCESS_CONTROL_ALLOW_METHODS]
            .to_str()
            .unwrap();
        assert!(methods.contains("PUT") && methods.contains("DELETE"));
    }

    #[tokio::test]
    async fn an_internal_transfer_credits_the_payees_next_share_note() {
        let state = app();
        ok(&register(&state, "alice", 0).await);
        let watched = lnurlcash_core::recoverable::decode_cx1(&share(0).1).unwrap();
        let note = |i| encode_cp1(&derive_note_pubkey(&watched, i).unwrap());

        let (k1, h) = bearer(1);
        credit(&state, &h, 30_000);
        // a POST, never a GET, and with neither p nor pr
        let v = get(&state, &format!("/p/alice?amount=30000&k1={k1}")).await;
        assert!(reason(&v).starts_with("A k1 is only accepted"));
        let (_, hx) = bearer(8);
        let v = post(&state, "/p/alice", &format!("amount=30000&k1={k1}&p={hx}")).await;
        assert_eq!(reason(&v), "An internal transfer carries no p and no pr.");
        // the whole note, never part of it
        let part = post(&state, "/p/alice", &format!("amount=20000&k1={k1}")).await;
        assert!(reason(&part).contains("full value"));
        let body = format!("amount=30000&k1={k1}");
        ok(&post(&state, "/p/alice+tip", &body).await);
        // free of fees, at share note 0, and the note it came from is burned
        assert_eq!(
            get(&state, &format!("/w?p={}", note(0))).await["maxWithdrawable"],
            30_000
        );
        assert_eq!(value_of(&state, &k1).await, 0);
        // a retry is answered as the first, and credits nothing more
        ok(&post(&state, "/p/alice", &body).await);
        assert_eq!(
            reason(&get(&state, &format!("/w?p={}", note(1))).await),
            UNKNOWN_NOTE
        );

        // the next transfer skips a share note an open mint invoice names
        let (k1b, hb) = bearer(2);
        credit(&state, &hb, 20_000);
        let q1 = spend::note_id_of_ref(&note(1)).unwrap();
        state
            .store
            .create_mint("ab".repeat(32).as_str(), "lnbcrt1", 1000, 2000, &q1)
            .unwrap();
        ok(&post(&state, "/p/alice", &format!("amount=20000&k1={k1b}")).await);
        assert_eq!(
            get(&state, &format!("/w?p={}", note(2))).await["maxWithdrawable"],
            20_000
        );

        let (k1c, hc) = bearer(3);
        credit(&state, &hc, 20_000);
        for name in ["nobody", "mint"] {
            let v = post(
                &state,
                &format!("/p/{name}"),
                &format!("amount=20000&k1={k1c}"),
            )
            .await;
            assert_eq!(reason(&v), "unknown user", "{name}");
        }
        assert_eq!(value_of(&state, &k1c).await, 20_000);
    }

    /// Anybody can compute a registered share's next keys from its `cx1`:
    /// a mint `comment` naming one is refused (LUD-26).
    #[tokio::test]
    async fn a_mint_comment_may_not_name_a_shares_next_keys() {
        let state = melting_app(test_settings(), NODE_KEY);
        ok(&register(&state, "alice", 0).await);
        let watched = lnurlcash_core::recoverable::decode_cx1(&share(0).1).unwrap();
        let note = |i| encode_cp1(&derive_note_pubkey(&watched, i).unwrap());
        for i in [0, 19] {
            let v = get(&state, &format!("/p/cb?amount=20000&comment={}", note(i))).await;
            assert!(reason(&v).starts_with("That key belongs to"), "{i}");
        }
        ok_invoice(&get(&state, &format!("/p/cb?amount=20000&comment={}", note(20))).await);
        // past what it has received, the window moves on
        let (k1, h) = bearer(1);
        credit(&state, &h, 20_000);
        ok(&post(&state, "/p/alice", &format!("amount=20000&k1={k1}")).await);
        let v = get(&state, &format!("/p/cb?amount=20000&comment={}", note(21))).await;
        ok_invoice(&v);
        let v = get(&state, &format!("/p/cb?amount=20000&comment={}", note(0))).await;
        assert_eq!(reason(&v), "already in use");
    }

    /// A username registered before LUD-26 holds the old 64-byte cx1. It
    /// keeps auto-minting under the old purpose-2 tweak, and its owner moves
    /// it to a share with an update signed by the old branch key.
    #[tokio::test]
    async fn a_pre_lud26_address_keeps_working_until_it_is_moved() {
        let state = app();
        let legacy_node =
            legacy_branch_node(&derive_cash_root(&[7; 32]).unwrap(), "mint.example").unwrap();
        let legacy = legacy_cx1_of(&legacy_node).unwrap();
        let on_file = hex::encode([legacy.pubkey_x_only, legacy.chain_code].concat());
        state
            .store
            .register_username("alice", &on_file, &hex::encode(legacy.pubkey_x_only), None)
            .unwrap();
        assert_eq!(
            get(&state, "/.well-known/lnurlp/alice").await["callback"],
            "https://mint.example/p/alice"
        );

        let (k1, h) = bearer(1);
        credit(&state, &h, 30_000);
        ok(&post(&state, "/p/alice", &format!("amount=30000&k1={k1}")).await);
        let old_note =
            legacy_derive_note_pubkey(&legacy, Some(LEGACY_PURPOSE_LIGHTNING_ADDRESS), 0).unwrap();
        assert_eq!(
            get(&state, &format!("/w?p={}", encode_cp1(&old_note))).await["maxWithdrawable"],
            30_000
        );
        // the old cx1 is never registered anew
        let v = post(
            &state,
            "/.well-known/lnurlp/bob",
            &format!("cx1={}&sig=00", encode_legacy_cx1(&legacy)),
        )
        .await;
        assert_eq!(reason(&v), "Invalid cx1.");

        let (key1, cx1_1) = share(1);
        let sig = proof(&legacy_node, "update", "alice", Some(&cx1_1));
        let newsig = proof(&key1, "register", "alice", Some(&cx1_1));
        ok(&form(
            &state,
            "PUT",
            "/.well-known/lnurlp/alice",
            &format!("cx1={cx1_1}&sig={sig}&newsig={newsig}"),
        )
        .await);
        let (k1b, hb) = bearer(2);
        credit(&state, &hb, 20_000);
        ok(&post(&state, "/p/alice", &format!("amount=20000&k1={k1b}")).await);
        let watched = lnurlcash_core::recoverable::decode_cx1(&cx1_1).unwrap();
        let new_note = encode_cp1(&derive_note_pubkey(&watched, 0).unwrap());
        assert_eq!(
            get(&state, &format!("/w?p={new_note}")).await["maxWithdrawable"],
            20_000
        );
    }

    #[tokio::test]
    async fn a_melt_is_followed_by_its_verify_and_retried_into_the_same_answer() {
        let state = melting_app(test_settings(), NODE_KEY);
        let (k1, h) = bearer(1);
        credit(&state, &h, 50_000);
        let (pr, hash) = regtest_invoice(41, 50_000);
        let melt = format!("/w/cb?k1={k1}&pr={pr}");
        let v = get(&state, &melt).await;
        ok(&v);
        let verify = v["verify"].as_str().unwrap().to_string();
        // unguessable, never derived from the invoice (LUD-25)
        assert!(verify.starts_with("https://mint.example/verify/") && !verify.contains(&hash));
        let path = verify
            .trim_start_matches("https://mint.example")
            .to_string();

        // in flight: worth 0 at the GET, pending at the callback, and a
        // retry into the same invoice is the same melt
        assert_eq!(value_of(&state, &k1).await, 0);
        let (_, hb) = bearer(2);
        let rotate = swap(&[&k1], &[&hb], &[]);
        assert_eq!(reason(&post(&state, "/w/cb", &rotate).await), "pending");
        assert_eq!(get(&state, &melt).await, v);
        let (other, _) = regtest_invoice(42, 50_000);
        assert_eq!(
            reason(&get(&state, &format!("/w/cb?k1={k1}&pr={other}")).await),
            "pending"
        );
        // and nobody else melts into an invoice a melt is paying
        let (k1c, hc) = bearer(3);
        credit(&state, &hc, 50_000);
        let v2 = get(&state, &format!("/w/cb?k1={k1c}&pr={pr}")).await;
        assert!(reason(&v2).starts_with("Invoice already used"));
        assert_eq!(value_of(&state, &k1c).await, 50_000);
        let polled = get(&state, &path).await;
        assert_eq!(
            (polled["settled"].as_bool(), polled.get("preimage")),
            (Some(false), None)
        );

        // settled: the preimage, and still the same answer to a retry
        state
            .store
            .finalize_melt(&hash, Some(&"ab".repeat(32)))
            .unwrap();
        let polled = get(&state, &path).await;
        assert_eq!(polled["settled"], true);
        assert_eq!(polled["preimage"], "ab".repeat(32));
        assert_eq!(polled["pr"], pr.as_str());
        assert_eq!(get(&state, &melt).await, v);
        assert_eq!(
            reason(&post(&state, "/w/cb", &rotate).await),
            "already in use"
        );
        // the old payment-hash URL names nothing
        assert_eq!(
            reason(&get(&state, &format!("/verify/{hash}")).await),
            "Not found"
        );
    }

    #[tokio::test]
    async fn a_failed_melt_restores_the_note_and_may_be_melted_again() {
        let state = melting_app(test_settings(), NODE_KEY);
        let (k1, h) = bearer(1);
        credit(&state, &h, 50_000);
        let (pr, hash) = regtest_invoice(43, 50_000);
        let melt = format!("/w/cb?k1={k1}&pr={pr}");
        let v = get(&state, &melt).await;
        ok(&v);
        let path = v["verify"]
            .as_str()
            .unwrap()
            .trim_start_matches("https://mint.example")
            .to_string();
        state.store.restore_melt(&hash).unwrap();
        assert_eq!(reason(&get(&state, &path).await), "Not found");
        // outstanding again, worth what it was, and certified
        assert_eq!(value_of(&state, &k1).await, 50_000);
        // a failed melt is no accepted one: the same request is a new melt,
        // with a verify of its own (LUD-25)
        let again = get(&state, &melt).await;
        ok(&again);
        assert_ne!(again["verify"], v["verify"]);
        assert_eq!(get(&state, &melt).await, again);
        assert_eq!(reason(&get(&state, &path).await), "Not found");
    }

    /// LUD-25's fee vectors: what a mint credits, what a swap's outputs are
    /// worth, and which `pr` a melt accepts.
    #[tokio::test]
    async fn fees_follow_the_vectors() {
        let raw = include_str!("../tests/vectors/25-vectors.json");
        let fees = &serde_json::from_str::<Value>(raw).unwrap()["fees"];
        for case in fees["mint"].as_array().unwrap() {
            let settings = crate::state::Settings {
                base_fee_msat: case["base_msat"].as_u64().unwrap(),
                fee_ppm: case["ppm"].as_u64().unwrap(),
                min_sendable_msat: 1,
                min_mint_msat: 0,
                max_sendable_msat: u64::MAX,
                ..test_settings()
            };
            let amount = case["amount_msat"].as_u64().unwrap();
            match &case["error"] {
                Value::Null => assert_eq!(
                    settings.mint_credit_msat(amount),
                    case["credited_msat"].as_u64().unwrap(),
                    "{case}"
                ),
                expected => {
                    let state = melting_app(settings, NODE_KEY);
                    let (_, h) = bearer(1);
                    let v = get(&state, &format!("/p/cb?amount={amount}&comment={h}")).await;
                    assert_eq!(reason(&v), expected, "{case}");
                }
            }
        }
        for case in fees["swap"].as_array().unwrap() {
            let state = app();
            let mut k1s = vec![];
            for (i, value) in case["values_in_msat"]
                .as_array()
                .unwrap()
                .iter()
                .enumerate()
            {
                let (k1, h) = bearer(10 + i as u8);
                credit(&state, &h, value.as_u64().unwrap());
                k1s.push(k1);
            }
            let amounts: Vec<u64> = case["amounts_msat"]
                .as_array()
                .unwrap()
                .iter()
                .map(|a| a.as_u64().unwrap())
                .collect();
            let outs: Vec<(String, String)> =
                (0..=amounts.len()).map(|i| bearer(40 + i as u8)).collect();
            let k1s: Vec<&str> = k1s.iter().map(String::as_str).collect();
            let ps: Vec<&str> = outs.iter().map(|(_, h)| h.as_str()).collect();
            let v = post(&state, "/w/cb", &swap(&k1s, &ps, &amounts)).await;
            match &case["error"] {
                Value::Null => {
                    ok(&v);
                    for ((k1, _), want) in
                        outs.iter().zip(case["values_out_msat"].as_array().unwrap())
                    {
                        assert_eq!(&value_of(&state, k1).await, want, "{case}");
                    }
                }
                expected => assert_eq!(reason(&v), expected, "{case}"),
            }
        }
        for (i, case) in fees["melt"].as_array().unwrap().iter().enumerate() {
            let state = melting_app(test_settings(), NODE_KEY);
            let (k1, h) = bearer(1);
            credit(&state, &h, case["value_msat"].as_u64().unwrap());
            let w = get(&state, &format!("/w?p={h}")).await;
            assert_eq!(w["minWithdrawable"], case["minWithdrawable"], "{case}");
            assert_eq!(w["maxWithdrawable"], case["maxWithdrawable"], "{case}");
            let (pr, _) = regtest_invoice_for(60 + i as u8, case["pr_amount_msat"].as_u64());
            let v = get(&state, &format!("/w/cb?k1={k1}&pr={pr}")).await;
            if case["error"] == true {
                reason(&v);
                assert_eq!(value_of(&state, &k1).await, case["value_msat"], "{case}");
            } else {
                ok(&v);
                assert_eq!(value_of(&state, &k1).await, 0, "{case}");
            }
        }
    }

    /// Replays a spec transcript at `state`, reached as `host`, request by
    /// request. This mint's paths, wording and minimums differ from the
    /// transcript's SERVICE; every field the protocol fixes must agree.
    /// Certificates are signed now, not at the transcript's `t`, so they're
    /// checked for what they certify.
    struct Replay<'a> {
        state: &'a AppState,
        host: &'a str,
        key: String,
        /// What each `<placeholder>` stood for, once seen.
        vars: std::collections::HashMap<String, String>,
        preimage: String,
    }

    impl Replay<'_> {
        fn hash_of(&self, var: &str) -> String {
            payment_hash_of(self.state, &self.vars[var])
        }

        fn event(&mut self, event: &str) {
            let store = &self.state.store;
            match event {
                "<mint pr> is paid" | "<pay pr> is paid" => {
                    let var = event.split(' ').take(2).collect::<Vec<_>>().join(" ");
                    let hash = self.hash_of(&var);
                    assert!(
                        store
                            .settle_mint(&hash, &crate::mint::share_note_id)
                            .unwrap()
                            .is_some()
                    );
                }
                "<fee pr> is paid" => {
                    let hash = self.hash_of("<fee pr>");
                    assert!(store.settle_address_fee(&hash).unwrap().unwrap().registered);
                }
                "the payment fails" => {
                    store.restore_melt(&self.hash_of("<pr>")).unwrap();
                }
                "the payment settles" => {
                    store
                        .finalize_melt(&self.hash_of("<pr>"), Some(&self.preimage))
                        .unwrap();
                }
                other => panic!("unknown event {other:?}"),
            }
        }

        /// The request's path at this mint.
        fn path(&self, url: &str) -> String {
            let path = url.trim_start_matches(&format!("https://{}", self.host));
            match path.split_once("/cb") {
                Some((pay, rest)) if pay.starts_with("/lnurlp/") => {
                    let name = pay.trim_start_matches("/lnurlp/");
                    if name == "mint" {
                        format!("/p/cb{rest}")
                    } else {
                        format!("/p/{name}{rest}")
                    }
                }
                _ => path.to_string(),
            }
        }

        async fn step(&mut self, step: &Value) {
            if let Some(event) = step.get("event") {
                return self.event(event.as_str().unwrap());
            }
            let (method, url) = step["request"].as_str().unwrap().split_once(' ').unwrap();
            let mut url = url.to_string();
            let mut body = step["body"].as_str().unwrap_or_default().to_string();
            for (var, value) in &self.vars {
                url = url.replace(var, value);
                body = body.replace(var, value);
            }
            if (url.contains("<pr>") || body.contains("<pr>")) && !self.vars.contains_key("<pr>") {
                // an invoice for the value of the note it melts
                let pairs = query_pairs(Some(format!(
                    "{}&{body}",
                    url.split_once('?').map_or("", |(_, q)| q)
                )));
                let value = value_of(self.state, param(&pairs, "k1").unwrap()).await;
                let (pr, _) = regtest_invoice(77, value.as_u64().unwrap());
                url = url.replace("<pr>", &pr);
                body = body.replace("<pr>", &pr);
                self.vars.insert("<pr>".into(), pr);
            }
            let path = self.path(&url);
            let got = form_at(self.state, self.host, method, &path, &body).await;
            // the notes a certificate may be for: a k1's or p's, in order
            let pairs = query_pairs(Some(format!(
                "{}&{body}",
                path.split_once('?').map_or("", |(_, q)| q)
            )));
            let notes: Vec<String> = pairs
                .iter()
                .filter(|(k, _)| k == "k1" || k == "p")
                .filter_map(|(k, v)| match k.as_str() {
                    "k1" => spend::parse(v).map(|p| p.note_id),
                    _ => spend::note_id_of_ref(v),
                })
                .collect();
            let notes = if pairs.iter().any(|(k, _)| k == "p") && method == "POST" {
                // a swap certifies its p, never its k1
                pairs
                    .iter()
                    .filter(|(k, _)| k == "p")
                    .filter_map(|(_, v)| spend::note_id_of_ref(v))
                    .collect()
            } else {
                notes
            };
            let at = format!("{method} {path}");
            self.compare(&step["response"], &got, &notes, &at);
        }

        fn certifies(&self, cs1: &Value, note_id: &str, of: &Value) -> bool {
            let amount = lnurlcash_core::recoverable::decode_cs1_with_amount(of.as_str().unwrap())
                .unwrap()
                .amount_msat;
            lnurlcash_core::signature::verify_note_signature_hash(
                note_id,
                self.host,
                amount,
                cs1.as_str().unwrap_or_default(),
                &self.key,
            )
            .is_some()
        }

        fn compare(&mut self, want: &Value, got: &Value, notes: &[String], at: &str) {
            let payrequest = want["tag"] == "payRequest";
            for (key, expected) in want.as_object().unwrap() {
                let value = &got[key];
                match (key.as_str(), expected) {
                    // this mint's own paths, wording and minimums
                    ("callback", _) if payrequest => {}
                    ("defaultDescription" | "minSendable" | "maxSendable" | "metadata", _) => {}
                    ("c", Value::String(_)) => {
                        assert!(self.certifies(value, &notes[0], expected), "{at}: {got}")
                    }
                    ("c", Value::Array(want_all)) => {
                        let got_all = value.as_array().unwrap();
                        assert_eq!(got_all.len(), want_all.len(), "{at}: {got}");
                        for ((c, w), note) in got_all.iter().zip(want_all).zip(notes) {
                            assert!(self.certifies(c, note, w), "{at}: {got}");
                        }
                    }
                    ("preimage", Value::Null) => assert!(got.get("preimage").is_none(), "{at}"),
                    ("preimage", _) => assert_eq!(value, self.preimage.as_str(), "{at}"),
                    (_, Value::Object(_)) => self.compare(expected, value, notes, at),
                    (_, Value::String(s)) if s == "<reason>" => {
                        assert!(value.is_string(), "{at}: {got}")
                    }
                    (_, Value::String(s)) if s.starts_with('<') && s.ends_with('>') => {
                        let seen = value.as_str().unwrap_or_else(|| panic!("{at}: {got}"));
                        match self.vars.get(s) {
                            Some(known) => assert_eq!(seen, known, "{at}: {s}"),
                            None => {
                                // two placeholders never name one value
                                assert!(!self.vars.values().any(|v| v == seen), "{at}: {s}");
                                self.vars.insert(s.clone(), seen.to_string());
                            }
                        }
                    }
                    _ => assert_eq!(value, expected, "{at}: {key} in {got}"),
                }
            }
            // and nothing the transcript leaves out: no certificate on a
            // note worth 0
            if want.get("c").is_none() {
                assert!(got.get("c").is_none(), "{at}: {got}");
            }
        }
    }

    fn certificates_key(lud25: &Value) -> ([u8; 32], String) {
        let certificates = &lud25["certificates"];
        let sk = hex::decode(certificates["service_sk"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        (sk, certificates["mintPubkey"].as_str().unwrap().to_string())
    }

    /// LUD-25's bearer note: the preimage the transcripts spend.
    const BEARER_PREIMAGE: &str =
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    #[tokio::test]
    async fn the_lud25_transcript_replays() {
        let lud25: Value =
            serde_json::from_str(include_str!("../tests/vectors/25-vectors.json")).unwrap();
        let (sk, key) = certificates_key(&lud25);
        let state = melting_app(
            crate::state::Settings {
                fee_ppm: 0,
                onion_url: None,
                ..test_settings()
            },
            sk,
        );
        let mut replay = Replay {
            state: &state,
            host: "mint.example",
            key,
            vars: Default::default(),
            preimage: "cd".repeat(32),
        };
        for step in lud25["transcripts"]["steps"].as_array().unwrap() {
            replay.step(step).await;
        }
        assert!(replay.vars.contains_key("<verify 2>"));
    }

    #[tokio::test]
    async fn the_lud26_transcript_replays() {
        let lud25: Value =
            serde_json::from_str(include_str!("../tests/vectors/25-vectors.json")).unwrap();
        let lud26: Value =
            serde_json::from_str(include_str!("../tests/vectors/26-vectors.json")).unwrap();
        let (sk, key) = certificates_key(&lud25);
        let state = melting_app(
            crate::state::Settings {
                base_url: "https://cash.example.com".into(),
                onion_url: None,
                fee_ppm: 0,
                address_fee_msat: 21_000,
                ..test_settings()
            },
            sk,
        );
        let h = hex::encode(Sha256::digest(hex::decode(BEARER_PREIMAGE).unwrap()));
        credit(&state, &h, 5_000_000);
        let mut replay = Replay {
            state: &state,
            host: "cash.example.com",
            key,
            vars: Default::default(),
            preimage: String::new(),
        };
        for step in lud26["transcripts"]["steps"].as_array().unwrap() {
            replay.step(step).await;
        }
        assert!(replay.vars.contains_key("<pay pr>"));
    }

    #[tokio::test]
    async fn verify_knows_only_its_own_invoices() {
        let state = app();
        assert_eq!(
            reason(&get(&state, &format!("/verify/{}", "ab".repeat(32))).await),
            "Not found"
        );
    }

    #[tokio::test]
    async fn the_front_page_renders() {
        let req = Request::builder().uri("/").body(Body::empty()).unwrap();
        let res = router(app()).oneshot(req).await.unwrap();
        let body = res.into_body().collect().await.unwrap().to_bytes();
        let html = String::from_utf8(body.to_vec()).unwrap();
        assert!(html.contains("mint@mint.example"));
        assert!(html.contains("<svg"));
        // no node, nothing to connect to
        assert!(!html.contains("Connect to the node"));
    }
}
