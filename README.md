# lnurl-mint (Rust)

An [LNURLcash](https://github.com/lnurl/luds/blob/luds/25.md) mint, bearer
notes on LNURL-withdraw links (LUD-25) with deterministic notes and Lightning
Address auto-mint (LUD-26), that is its own Lightning node:
[ldk-node](https://github.com/lightningdevkit/ldk-node) (LDK for Lightning,
BDK for the on-chain wallet) in one binary. There are no lnd, cln or spark
backends to configure.

It is a rewrite of [lnurl-mint](../lnurl-mint) (Python) built on the code of
[cln-mint](../cln-mint), which already ported lnurl-mint's protocol logic to
Rust. Note handling comes from
[`lnurlcash-core`](https://github.com/lnurlcash/lnurlcash-core); whether a
spend opens its note is decided by Bitcoin Core's own interpreter, through
[`lnurlcash-kernel`](https://github.com/lnurlcash/kernel).

**Status: phases 0–3 of [PLAN.md](PLAN.md) are done.** The node runs
in-process and the money paths work against real nodes on regtest: minting,
rotate, split, merge and melting, LUD-21 verify, `cs1` certificates signed by
the node key, restarts, and crash recovery. On mainnet the node fetches the
network graph by Rapid Gossip Sync at startup, so it can route melts right
away. It passes
[lnurlcash-conformance](https://www.npmjs.com/package/lnurlcash-conformance)'s
grader against a live regtest mint. A fresh mint gets its first inbound
channel from an LSPS2 provider (see "Inbound liquidity"). It ships as a Docker
image and a nix flake with a NixOS module. Not yet: NIP-57 zaps.

## How it differs from lnurl-mint and cln-mint

* **One funding source: this process.** ldk-node runs the node and its
  on-chain wallet, syncing from your bitcoind, or from an Electrum server
  (electrs, Fulcrum) in front of one. There are no RPC credentials to an
  external node, so the mint now needs its own channels and liquidity (see
  "Running a node").
* **Settlement is pushed by the node's events, never polled.** A payment
  arriving is claimed only if it pays an unsettled mint invoice (anything else
  is failed back), and its note is credited once it is claimed. A melt's notes
  burn on `PaymentSuccessful` and are released on `PaymentFailed`, which comes
  only once no HTLC of the payment is left. Events sit in a persisted queue
  and are acknowledged only after the store took them, so a store write that
  fails is retried, across restarts too.
* **A melt that provably cannot leave is answered with its reason** (for
  example "Could not find a route to pay this invoice."), its notes are
  released and its invoice stays usable. lnurl-mint answers `OK` first and
  reports nothing. Once a payment has left, the answer is `OK` as before.
* **No preimage is stored for a mint invoice.** It is derived from the seed
  and the note the invoice credits (a note id names one mint invoice ever),
  and LUD-21 recomputes it the same way.
* **Mint invoices commit to the LUD-06 metadata by `description_hash`**, as in
  cln-mint. Legacy 65-byte `ck1`s are refused, and registration proofs bind
  the domain (LUD-26), as in cln-mint.

## Building

You need Rust 1.87 or newer, a C++20 compiler, CMake ≥ 3.22 and Boost ≥ 1.74
headers (`apt install cmake libboost-dev`). `lnurlcash-kernel` compiles Bitcoin
Core's kernel from source and links it statically, so the first build takes a
few minutes.

```sh
cargo build --release   # or --profile optimized for a stripped, LTO'd binary
```

## Running

```sh
cp .env.example .env    # set BASE_URL, BITCOIND_RPC and its credentials
./target/release/lnurl-mint
```

Every option is a flag (`lnurl-mint --help`) and an environment variable,
read from `.env` too, under lnurl-mint's names. Run one process per data
directory: note reservation and melt reconciliation are coordinated inside
the process.

### Running a node

**The network graph.** To route melts, the node needs a map of the public
Lightning network. On mainnet it downloads one at startup by Rapid Gossip
Sync from LDK's server (`rapidsync.lightningdevkit.org`): about 2 MB the
first time, then only the changes, periodically. Gossip from the node's own
peers keeps updating the same graph. The server is semi-trusted: it can
leave channels out, which makes some routes fail, but it can't take funds.
`RGS_URL` points the node at another server, and `RGS_URL=none` turns this
off. Other networks have no default server; there the graph comes from peer
gossip alone. Admin `info` shows the graph's size and the last sync.

On first start the mint creates `<DATA_DIR>/seed`, the one secret the
node's keys, the wallet's and the mint invoices' preimages are derived from.
**Back up the whole data directory**: the seed alone does not recover channel
funds, and restoring an old copy of `ldk-node/` while channels are open can
lose them, as with any Lightning node.

```
<DATA_DIR>/seed           32 bytes, mode 0600
<DATA_DIR>/ldk-node/      ldk-node: channel manager and monitors, wallet, payments, peers, graph
<DATA_DIR>/mint.sqlite3   the notes
<DATA_DIR>/admin.sock     the admin socket, while the mint runs
```

The node needs outbound liquidity to pay melts and inbound liquidity to be
paid for mints. With the admin API: fund the wallet (`POST /node/address`),
open channels (`POST /node/channels`), and let a peer open one to you (inbound
channels are accepted). Channels are anchor channels, so keep some confirmed
coins in the wallet: closing a channel pays its fee from them. Funds from a
closed channel are swept back to the wallet.

### The chain: bitcoind or Electrum

The node follows the chain through one of two sources:

* **bitcoind's RPC** (`BITCOIND_RPC`, with a cookie or a user and password).
* **An Electrum server** (`ELECTRUM_URL=tcp://host:50001` or `ssl://…`),
  such as electrs or Fulcrum over your own Bitcoin Core. No RPC credentials
  are needed, and one server can serve many mints. `ELECTRUM_SYNC_SECS` sets
  how often the node polls it (at least 10). The default is ldk-node's: 80 s
  for the wallet and 30 s for channels.

Set one of the two. With neither, the mint runs without a node.

### Inbound liquidity: bootstrapping a channel

A new mint can't be paid: nobody has a channel to it. Opening one yourself
gives you outbound liquidity only. An LSPS2 Lightning Service Provider opens
a channel *to* the mint, "just in time", when a payment for it arrives. To
bootstrap:

1. Set `LSP_NODE=pubkey@host:port` (and `LSP_TOKEN` if the LSP asks for one)
   and restart the mint.
2. **Create a bootstrap invoice and pay it from outside the mint**, from any
   Lightning wallet of your own:

   ```sh
   lnurl-mint-cli bootstrap 100000 --max-fee-sat 2000
   ```

   (or the admin UI's Payments tab, or `POST /node/bootstrap`). The LSP holds
   the payment, opens a channel to the mint, and forwards the payment over
   it, keeping its opening fee. The rest lands on the mint's side of the new
   channel: it is the operator's money, not a note.
3. The channel is usable at once (zero-conf), and the mint can be paid for
   mints. `lnurl-mint-cli channels` shows it.

The bootstrap invoice must be paid from outside: this mint has no channel yet
to pay it with, and a wallet melting a note into it would just move value in a
circle. `--max-fee-sat` caps what the LSP may keep; without it, any fee the
LSP quotes is accepted. The LSP is trusted in two ways: it broadcasts the
zero-conf funding transaction, and since a fresh mint has no on-chain coins
for an anchor reserve, it is trusted to get the channel's commitment
confirmed if the channel is closed.

Stop the mint with SIGTERM/Ctrl-C: it writes the channel state on the way
out. A hard kill (SIGKILL, power loss) just after a payment can leave LDK's
channel manager older than a channel monitor. LDK then force-closes that
channel on the next start. No funds are lost beyond on-chain fees, and a melt
caught in it resolves on-chain: its note burns if the payee was paid, and is
released otherwise.

The note database keeps lnurl-mint's schema, and an lnurl-mint `mint.db`
opens as is (older column names are migrated on first open). See PLAN.md's
"Migration" for moving a live mint, whose sats sit on its old node.

## Docker

Released images are on Docker Hub as
[`lnurlcash/lnurl-mint-rust`](https://hub.docker.com/r/lnurlcash/lnurl-mint-rust)
(linux/amd64):

```sh
docker run -d --name lnurl-mint-rust --network host --stop-timeout 60 \
  -v lnurl-mint-rust:/data --env-file .env \
  lnurlcash/lnurl-mint-rust
```

Or build it yourself with `make build` (`docker build -t lnurl-mint-rust .`).
`make run` starts it with `.env`; `make run IMAGE_NAME=lnurlcash/lnurl-mint-rust`
runs the released image instead. It runs the container as the user running
`make` (`--user`), with its state in `./data`, owned by that user
(`DATA=/path` to move it).

Run it as the user bitcoind runs as, and the mint reads bitcoind's RPC cookie
with bitcoind's own permissions; nothing changes on bitcoind's side:
* The default cookie is `~/.bitcoin/.cookie`; override it with
  `make run BITCOIN_COOKIE=/home/bitcoin/bitcoin/.cookie`.
* Its directory is mounted read-only at `/bitcoin`, and `BITCOIND_RPC_COOKIE`
  points there. The directory is mounted rather than the file because bitcoind
  writes a new cookie on each restart, and a single-file mount would keep the
  old one.
* `make run` warns when the container won't be able to read the cookie.
  Running as another user also works if bitcoind has `rpccookieperms=group`
  and the data directory is group-searchable (`chmod g+x`); the container gets
  the cookie's group.

bitcoind writes a new cookie each time it restarts, and the node keeps the
credentials it started with. So the mint watches the cookie: when it changes,
the mint shuts down cleanly with a non-zero exit code, and its supervisor
starts it again with the new cookie (`make run` uses `--restart always`, the
NixOS module `Restart=on-failure`). Run it under a supervisor when you use a
cookie, or use `BITCOIND_RPC_USER`/`_PASSWORD`.

The image runs as a non-root user (uid 1000) with `DATA_DIR=/data`: keep that
volume, it holds the seed and the channels. `--network host` lets
`BITCOIND_RPC=127.0.0.1:8332` reach a bitcoind on the host, and keeps the
admin API on the host's loopback. Without host networking, publish `8111`
(LNURL) and `9735` (peers), and point `BITCOIND_RPC` at bitcoind's address.

Stop it with `docker stop -t 60`: on SIGTERM the node writes its channel
state before exiting. Docker's default 10 seconds, then a SIGKILL, can
force-close a channel (see "Running a node").

The binary links Bitcoin Core's kernel statically. The runtime image holds
it, libc and the C++ runtime, nothing else. Base images are pinned by digest.

## Nix

```sh
nix build                 # the package; its build runs cargo test
nix run . -- --help
nix develop               # cargo, the kernel's C++ toolchain, bitcoind, python, node
nix flake check -L        # package, module evaluation, and a NixOS VM on regtest
```

On NixOS, run it as a hardened systemd service next to nixpkgs' bitcoind:

```nix
{
  inputs.lnurl-mint.url = "github:lnurlcash/lnurl-mint-rust";

  outputs = { nixpkgs, lnurl-mint, ... }: {
    nixosConfigurations.myhost = nixpkgs.lib.nixosSystem {
      modules = [
        lnurl-mint.nixosModules.lnurl-mint
        {
          services.bitcoind.main = {
            enable = true;
            extraConfig = "rpccookieperms=group";
          };
          services.lnurl-mint = {
            enable = true;
            baseUrl = "https://mint.example.com";
            bitcoind = {
              rpc = "127.0.0.1:8332";
              unit = "bitcoind-main.service";
              cookieFile = "/var/lib/bitcoind-main/.cookie";
            };
            extraGroups = [ "bitcoind-main" ];
            lightning.openFirewall = true;
            # secrets stay out of the nix store: ADMIN_TOKEN=...
            environmentFiles = [ "/run/secrets/lnurl-mint" ];
          };
        }
      ];
    };
  };
}
```

`lnurl-mint-cli` is on the system's PATH; the admin socket belongs to the
service's dynamic user, so run it as root:
`sudo lnurl-mint-cli --data-dir /var/lib/lnurl-mint info`.

The service runs as a dynamic user with a locked-down sandbox. Its state
(seed, channels, wallet, notes) lives in `/var/lib/lnurl-mint`, mode 0700,
and it gets 120 seconds to stop gracefully. Every other setting in
`.env.example` goes through `services.lnurl-mint.settings`. On test
networks bitcoind keeps its cookie in a 0700 subdirectory; there, use an RPC
user and password in an environment file.

## Upgrading to LUD-25/26 as of luds b071263

This release follows lnurl/luds `b071263` (lnurlcash-core 0.5.0, graded
against lnurlcash-conformance 0.19.0). Nothing in the database needs
migrating by hand: on start a `verify_tokens` table and two columns
(`burns.outputs`, `mints.requested_msat`) are added. It is a clean break for
wallets: one on an older lnurlcash-core or `@lnurlcash/kit` cannot mint,
swap or verify notes here, and one on the new ones cannot use a mint that
has not upgraded. Notes themselves survive: every outstanding note keeps its
value and its spend.

What breaks for people's wallets:

- **One `lnurlcash` object.** `withdrawLink`, `mintPubkey` and `fees` move
  from the top of the mint payRequest (and every Lightning Address) into
  `lnurlcash`; `mintPubkey`, `fees` and the certificate `c` likewise on a
  note's withdrawRequest. The `Mint fees:` metadata token is gone: fees are
  `lnurlcash.fees = {"base_msat", "ppm"}`, the same everywhere. A wallet that
  reads the old fields sees no note and no mint.
- **A mint invoice quotes its credit** (`lnurlcash.credit`), in whole msat:
  `amount - base - floor(amount * ppm / 1e6)`, no longer rounded to sats. One
  that would credit under 1000 msat is refused `insufficient value`. Asking
  again for the same note at the same amount returns the same invoice; at
  another amount, `pending`.
- **Swaps are one form POST** to `/w/cb`: every `k1`, a `p` per new note and
  one fewer `amount` than `p` (the last `p` gets the rest). They are free:
  the old split fee (`BASE_FEE_MSAT` off the change) and the merge refund are
  gone. `p1`, `p2` and `c2` are gone; the answer is `"c": [cs1, ...]`, one per
  `p`. A GET without `pr` (an old rotate, split or merge) is refused. A melt
  stays a GET.
- **Melts** accept a `pr` from the value rounded down to whole sats up to the
  value, or an amountless one (paid the value); the mint keeps the msat
  remainder. After a melt fails, the same note may be melted into the same
  `pr` again, with a new `verify`.
- **Certificates are timed** `cs1`s (69 bytes, signed at `t`). Old
  certificates are not read, and wallets on the new libraries cannot read
  them: a holder re-fetches with the informational GET.
- **Note states.** A burned or pending note answers the informational GET
  worth 0 with no certificate; a note named by an open mint invoice is
  pending, and by an expired one burned. A note never credited is exactly
  `unknown note`. `/verify/` URLs are random tokens: a saved
  `/verify/<payment_hash>` link answers `Not found`.
- **LUD-26.** Registration proofs are BIP-340 tagged hashes
  (`LNURLcash/register` etc.): every proof signed by an older wallet is
  refused. A username is `a-z0-9-_.` as sent (`Alice` is refused, not
  lowercased). The address fee is no longer advertised: the registration's
  `pr` is the quote. A repeated POST or PUT is a retry. `mint@<domain>?cx1=`
  finds a share's username. An internal transfer is a POST to the Lightning
  Address's callback; a `k1` on a GET is refused. A mint `comment` naming one
  of a registered share's next 20 keys is refused.

For operators: `BASE_FEE_MSAT` no longer needs to be whole sats, and is no
longer charged on splits. `MAX_K1S` now caps both `k1` and `p` per swap
(LUD-25 asks for at least 20). Mint invoices expire after an hour; a payment
for an expired one is failed back.

## Endpoints

| | |
|---|---|
| `GET /.well-known/lnurlp/<username>` | LUD-16 payRequest with LUD-25's `lnurlcash` object (`withdrawLink`, `mintPubkey`, `fees`). `_`, `mint` and `USERNAME` are the mint itself; a registered username is an ordinary Lightning Address (`<username>+<tag>` too) with the same `lnurlcash` and no `commentAllowed`. |
| `GET /.well-known/lnurlp/mint?cx1=` | LUD-26 check: `{"status": "OK", "username"}` for a registered or held share, else `cx1 already used` or `unknown cx1`. |
| `POST /.well-known/lnurlp/<username>` | LUD-26 register, form body `cx1=&sig=[&npub=]`: `sig` by the share's own key. Never overwrites, and a share is never accepted twice; the same registration again is a retry. With `ADDRESS_FEE_MSAT` set, answers `{"status": "OK", "pr"}` (the quote) and holds the username until that invoice is paid (from any wallet, or by melting a note here), releasing it if the invoice expires unpaid. |
| `PUT /.well-known/lnurlp/<username>` | LUD-26 update to a new share, form body `cx1=&sig=&newsig=`: `sig` by the key on file, `newsig` by the new share. A repeat is a retry. |
| `DELETE /.well-known/lnurlp/<username>` | LUD-26 unregister, form body `sig=` by the key on file. |
| `GET /p/cb?amount=&comment=` | Mint: `comment` is `cp1<Q>` or a bearer note's hex `h`. Answers the invoice with `lnurlcash.credit`; the same request again gets the same invoice. |
| `GET /p/<username>?amount=` | Auto-mint: once paid, credits the share's next unused note, as quoted. |
| `POST /p/<username>` | LUD-26 internal transfer, form body `amount=&k1=`: burns the note (`amount` its full value) and credits it, free of fees, to the share's next unused note. |
| `GET /w?k1=<spend>` / `GET /w?p=<cp1 or h>` | Informational withdrawRequest with `payLink` and `lnurlcash` (`mintPubkey`, `fees`, a timed `cs1` certificate `c`); never burns. `minWithdrawable` is the value rounded down to whole sats. A burned or pending note is worth 0 with no `c`; one never credited is `unknown note`. `Cache-Control: no-store`. |
| `GET /w/cb?k1=&pr=` | Melt, LUD-03: `pr` from `minWithdrawable` to `maxWithdrawable`, or amountless. Its `OK` carries `verify`; its retry, the same note into the same `pr`, gets the same answer. `Cache-Control: no-store`. |
| `POST /w/cb` | Swap, form body: `k1` per note to burn, `p` per note to mint, one fewer `amount` than `p` (each `p` but the last worth its `amount`, the last the rest). Rotate, split and merge alike, free. Answers `"c": [...]`, a certificate per `p`; its retry gets the same answer. `Cache-Control: no-store`. |
| `GET /verify/<token>` | LUD-21, by an unguessable token: for melts always, and for mint invoices unless `VERIFY_ENABLED=false`. A melt's answers `settled: false` in flight, `settled: true` with the preimage once burned, and `Not found` once its payment failed and the note was restored. |
| `GET /.well-known/lnurlw/<username>` | Informational: node, bounds, outstanding total. |
| `GET /.well-known/nostr.json?name=` | NIP-05. |
| `GET /` | The mint's Lightning Address and its QR code. |

Every LNURL endpoint answers HTTP 200, with `{"status": "ERROR", "reason"}` on
failure (LUD-01).

### Admin CLI

`lnurl-mint-cli` runs every admin function from a shell, and works whether or
not the admin HTTP API is on. The mint always serves its admin functions on a
Unix socket, `<DATA_DIR>/admin.sock` (`ADMIN_SOCKET` to move it), with mode
0600: running as the mint's own user is the authentication, so no token is
needed. The CLI finds the socket from `DATA_DIR`, in the environment or `.env`,
just as the mint does:

```sh
lnurl-mint-cli info                      # next to the mint's .env
docker exec lnurl-mint-rust lnurl-mint-cli balance
lnurl-mint-cli channels
lnurl-mint-cli open 02abc…@host:9735 1000000 --public
lnurl-mint-cli invoice 50000 "top up"
lnurl-mint-cli bootstrap 100000 --max-fee-sat 2000   # see "Inbound liquidity"
lnurl-mint-cli pay lnbc1… --max-fee-sat 50
lnurl-mint-cli send bc1q… --all
lnurl-mint-cli --help                    # every command
```

Replies are JSON; a refusal goes to stderr with a non-zero exit code. For a
mint elsewhere, `--admin host:port --token …` (or `LNURL_MINT_ADMIN` and
`ADMIN_TOKEN`) uses its admin HTTP API instead.

The socket also keeps a data directory to one mint: a second mint started on
the same `DATA_DIR` finds the first one's socket answering and refuses to
start, before it touches the database or the node.

### Admin UI

The admin HTTP API and web UI are optional: they are served only when
`ADMIN_TOKEN` is set. With it set, open `ADMIN_LISTEN` (default
`http://127.0.0.1:8112/`) in a browser and sign in with the token. The UI has
five tabs:

* **Overview:** node status, notes outstanding, and how much of them the
  node's outbound liquidity covers.
* **Channels:** open, close and force-close channels; connect peers.
* **Payments:** create invoices to receive liquidity, and pay invoices.
* **Wallet:** balances, receive addresses with QR codes, on-chain sends.
* **Notes:** pending melts and reconcile, note lookup, registered usernames and those waiting for their address fee.

Signing in trades the token for a session cookie (`HttpOnly`,
`SameSite=Strict`, 12 hours), so the page's script never holds a credential.
A change made with that cookie must come from the admin page's own origin.
Sessions live in memory: a restart signs everyone out. The page loads
nothing from outside the binary and is served under a strict
Content-Security-Policy.

The admin listens on loopback by default. To reach it from elsewhere, use an
SSH tunnel (`ssh -L 8112:127.0.0.1:8112 host`) or a TLS reverse proxy. Behind
a proxy that sets `X-Forwarded-Proto: https`, the cookie is also marked
`Secure`.

### Admin API

Served on `ADMIN_LISTEN` only when `ADMIN_TOKEN` is set. Every request carries
`Authorization: Bearer <ADMIN_TOKEN>`, or the UI's session cookie. The same
routes, without that check, are on the admin socket the CLI uses:

| | |
|---|---|
| `GET /info` | URLs, fees, `mintPubkey`, Lightning status and totals. |
| `GET /note/<cp1 or h>` | A note's status and value. |
| `GET /pending` | Notes reserved by in-flight melts, by payment hash. |
| `POST /reconcile` | Resolve pending melts now. |
| `GET /users` | Registered usernames, their `cx1` (`legacy` for one registered before LUD-26) and next index, and under `held` the usernames waiting for their address fee. |
| `GET /node/balance` | On-chain and Lightning balances. |
| `POST /node/address` | A fresh address to fund the wallet. |
| `GET /node/peers`, `POST /node/peers` `{"peer": "pubkey@host:port"}` | List or connect peers. |
| `GET /node/channels`, `POST /node/channels` `{"peer", "amount_sat", "public"}` | List or open channels (`peer` may be `pubkey@host:port`). |
| `POST /node/channels/close` `{"channel_id", "force"}` | Close a channel. |
| `POST /node/invoice` `{"amount_msat", "description"}` | An invoice paying the node itself, crediting no note. |
| `POST /node/bootstrap` `{"amount_msat", "description", "max_fee_msat"}` | A bootstrap invoice: paid from outside, the LSP opens a channel to the node. |
| `GET /node/invoice/<payment_hash>` | Whether such an invoice (or a bootstrap one) was paid. |
| `POST /node/pay` `{"bolt11", "max_fee_msat"}` | Pay from the node's liquidity. |
| `GET /node/payment/<payment_hash>` | `complete`, `pending`, `failed` or `absent`. |
| `POST /node/send` `{"address", "amount_sat"}` | Send on-chain (everything, without `amount_sat`). |
| `GET /qr?data=` | An SVG QR code, for the UI. |

## Releasing

The git tag is the version. `Cargo.toml` carries a `0.0.0` placeholder, as
lnurlcash-core does, and local builds report it. To release:

```sh
make release VERSION=0.1.0    # tags v0.1.0 and pushes the tag
```

`.github/workflows/release.yml` then:
* stamps `0.1.0` into `Cargo.toml` and `Cargo.lock`, refusing a tag that isn't
  `vMAJOR.MINOR.PATCH`;
* builds the image, whose `lnurl-mint --version`, admin `/info` and admin UI
  report that version;
* pushes `lnurlcash/lnurl-mint-rust` tagged `X.Y.Z`, `X.Y`, `X` and `latest`;
* creates a GitHub release with generated notes.

The repository needs the secrets `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN`
(a Docker Hub access token, not the password), as in lnurl-mint.

## Lint

```sh
make check    # rustfmt, clippy, ruff (e2e/*.py), biome (admin UI JS/CSS, e2e/*.mjs)
make format   # apply all three formatters
```

Ruff runs through `uvx`. Biome, the conformance grader and Playwright are
pinned in `e2e/package.json` (`npm ci --prefix e2e`).

## Tests

```sh
cargo test
```

This runs LUD-25's and LUD-26's test vectors against Bitcoin Core's
interpreter, the store's transactions and migrations, the protocol over HTTP
for everything that needs no Lightning, and checks that `cs1` signatures are
byte-identical to LDK's own `signmessage`.

The money paths run end to end on regtest, with a real bitcoind and mint
processes: A under test, B paying and being paid and acting as an LSPS2
provider, C unreachable, F fresh, D on its own cookie-authenticated bitcoind,
and E syncing from electrs alone (`ELECTRS=docker:<image>` or a binary path;
`make e2e` and CI use electrs 0.10.10, pinned by digest).
B's LSP needs a build with `--features test-lsp`, which `make e2e` does:

```sh
make e2e BITCOIN_BIN=/path/to/bitcoin-31.1/bin
# which is: npm ci --prefix e2e; npx --prefix e2e playwright install chromium
#           cargo build --features test-lsp
#           CONFORM=1 UI=1 MINT_BIN=target/debug/lnurl-mint python3 e2e/regtest.py
```

`e2e/regtest.py` covers:
* channel opens funded from the node's on-chain wallet;
* a real mint and its LUD-21 proof, a rotate, a real melt and its proof;
* a melt that can't be routed: refused, note kept;
* LSPS2: a fresh mint F with no funds and no channels creates a bootstrap
  invoice, A pays it, B opens a channel to F, and F mints its first note;
* a restart with reconnection;
* a crash between reserving a melt's notes and sending it: once a channel is
  usable again the melt is sent, the payee paid once, and the note burned;
* Electrum: E, on electrs alone, sees its wallet funded, opens a channel to B
  and accepts one, mints a note B pays for and melts it back;
* a SIGKILL mid-melt: the note burns exactly when the payee was paid, and a
  force-closed channel's funds are swept back;
* bitcoind restarting with a new cookie under a running mint that
  authenticates by cookie: the mint exits cleanly, non-zero, and once
  restarted syncs with the new cookie.

Two optional steps:

* **`CONFORM=1`:** grades A with
  [lnurlcash-conformance](https://www.npmjs.com/package/lnurlcash-conformance)'s
  grader. It mints two fresh notes with real payments from B. On the first it
  runs the read-only checks plus the minted-value check. The second gets the
  full `--spend` run: rotate, split and merge, retries, refusals that must be
  atomic, script-path spends and time claims, and domain-bound key-path
  spends. Current result: 49 checks pass. The one warning is the optional
  `/stats` endpoint, which is outside LUD-25. The grader never melts; the
  regtest test covers melts.
* **`UI=1`:** runs `e2e/admin_ui.mjs`, the admin UI in headless Chromium
  against A. It checks a wrong token and the login, every tab with live data,
  an invoice and an address with their QR codes, the session surviving a
  reload, every tab at phone width, and logout. Any console error other than
  the expected 401s fails it, CSP violations included.
  `UI_SCREENSHOTS=<dir>` keeps its screenshots.

CI runs all of it in four jobs: lint, test, e2e and docker, plus `nix flake
check`. When the e2e job fails it uploads the mints' logs and the screenshots.
