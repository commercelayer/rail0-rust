# rail0-sdk

Rust SDK for the [RAIL0](https://github.com/commercelayer/rail0) stablecoin payment gateway: a typed async client for its REST API, plus the client-side signing of authorizations (EIP-3009) and transactions (EIP-1559). It follows the [TypeScript SDK](https://github.com/commercelayer/rail0-ts), with Rust names.

It runs on [tokio](https://tokio.rs).

## Installation

```bash
cargo add rail0-sdk
cargo add tokio --features macros,rt-multi-thread
```

The crate is used as `rail0`.

## Gateways

| | Base URL | Chain |
| --- | --- | --- |
| Test | `https://api.stg.rail0.xyz` | Arc Testnet (`5042002`), test funds only. Its data may be reset |
| Production | `https://api.rail0.xyz` | Arc (`5042`). **Not open yet**: the address does not answer |

The examples use the production address. Until it opens, put the test one in the base URL and in the sign-in domain (`api.stg.rail0.xyz`).

The full API reference is each gateway's OpenAPI schema, at [`/openapi.json`](https://api.stg.rail0.xyz/openapi.json).

## Quick start

Every `/payments` route needs a session, and each party acts from its own: the **buyer** creates and signs the payment, the **merchant** authorizes and captures it. So a flow has two clients.

```rust,no_run
use rail0::*;

fn client() -> Rail0Client {
    Rail0Client::new(ClientOptions {
        base_url: "https://api.rail0.xyz".into(),
        ..Default::default()
    })
}

async fn pay(buyer_key: PrivateKey, merchant_key: PrivateKey) -> Result<()> {
    let (buyer, merchant) = (client(), client());
    buyer.auth.login(&buyer_key, "api.rail0.xyz", 1).await?;
    merchant.auth.login(&merchant_key, "api.rail0.xyz", 1).await?;

    // 1. The buyer creates the payment and signs it.
    let request = CreatePaymentRequest {
        chain_id: 5042002,
        mode: PaymentMode::Authorize,
        amount: "50.00".into(),
        token: "0x3600000000000000000000000000000000000000".into(),
        payer: buyer_key.address(),
        payee: merchant_key.address(),
        ..Default::default()
    };
    let created = buyer.payments.create(&request, None).await?;
    let id = &created.rail0_id;
    let signature = sign_payment(&buyer_key, &created, Some("50.00"))?;
    buyer.payments.sign(id, &signature.to_hex()).await?;

    // 2. The merchant authorizes: prepare, sign, submit.
    let payment = merchant.payments.get(id).await?;
    let prepared = merchant.payments.authorize_prepare(id, None).await?;
    let operation = TransactionOperation::Authorize;
    let raw = sign_transaction(&merchant_key, &prepared, &payment, operation, None, None)?;
    merchant.payments.authorize(id, &raw).await?;
    let authorized = merchant.payments.wait_until_settled(id, &WaitOptions::default()).await?;
    if authorized.status != PaymentStatus::Authorized {
        panic!("{:?}", authorized.last_error_code); // settled is not successful
    }

    // 3. The merchant captures, all or in part.
    let prepared = merchant.payments.capture_prepare(id, "50.00", None).await?;
    let operation = TransactionOperation::Capture;
    let raw = sign_transaction(&merchant_key, &prepared, &payment, operation, Some("50.00"), None)?;
    merchant.payments.capture(id, &raw).await?;
    let captured = merchant.payments.wait_until_settled(id, &WaitOptions::default()).await?;
    println!("{}", captured.status); // captured
    Ok(())
}
```

A `PrivateKey` is parsed from hex: `"0x…".parse::<PrivateKey>()?`.

Runnable programs are in [`examples/`](examples): authorize and capture, charge, refund, dispute, webhooks, payouts.

### More examples

**Charge**: one step, without escrow. The buyer creates the payment with `PaymentMode::Charge` and signs it in the same way, then the merchant charges it.

```rust,no_run
use rail0::*;

async fn charge(merchant: &Rail0Client, merchant_key: &PrivateKey, id: &str) -> Result<()> {
    let payment = merchant.payments.get(id).await?;
    let prepared = merchant.payments.charge_prepare(id, None).await?;
    let raw = sign_transaction(merchant_key, &prepared, &payment, "charge", None, None)?;
    merchant.payments.charge(id, &raw).await?;
    let charged = merchant.payments.wait_until_settled(id, &WaitOptions::default()).await?;
    println!("{}", charged.status); // charged
    Ok(())
}
```

**Refund**, by the merchant, all or in part. It takes two signatures: the authorization, then the transaction.

```rust,no_run
use rail0::*;

async fn refund(merchant: &Rail0Client, merchant_key: &PrivateKey, id: &str) -> Result<()> {
    let payment = merchant.payments.get(id).await?;
    let mut params = PrepareRequest {
        amount: Some("10.00".into()),
        ..Default::default()
    };
    let phase1 = merchant.payments.refund_prepare(id, &params, None).await?;
    let signature = sign_refund(merchant_key, &phase1, &payment, "10.00")?;

    params.signature = Some(signature.to_hex());
    params.reason = Some(RefundReason::Returned.to_string());
    let phase2 = merchant.payments.refund_prepare(id, &params, None).await?;
    let raw = sign_transaction(merchant_key, &phase2, &payment, "refund", Some("10.00"), None)?;
    merchant.payments.refund(id, &raw).await?;
    let refunded = merchant.payments.wait_until_settled(id, &WaitOptions::default()).await?;
    println!("{}", refunded.refundable_amount);
    Ok(())
}
```

**Dispute**, by the buyer. It is a signal to the merchant and moves no money. `close_dispute_prepare` and `close_dispute` close it in the same way.

```rust,no_run
use rail0::*;

async fn dispute(buyer: &Rail0Client, buyer_key: &PrivateKey, id: &str) -> Result<()> {
    let payment = buyer.payments.get(id).await?;
    let prepared = buyer.payments.dispute_prepare(id, Some("not_received"), None).await?;
    let raw = sign_transaction(buyer_key, &prepared, &payment, "dispute", None, None)?;
    buyer.payments.dispute(id, &raw).await?;
    let disputed = buyer.payments.wait_until_settled(id, &WaitOptions::default()).await?;
    println!("{}", disputed.disputed); // true
    Ok(())
}
```

## Payment lifecycle

Every on-chain operation is a **prepare** (returns an `unsigned_transaction`) and a **submit** (answers at once: wait with `payments.wait_until_settled`).

| Operation | Methods | Who | What it does |
| --- | --- | --- | --- |
| Authorize | `authorize_prepare`, `authorize` | merchant | Moves the funds to escrow |
| Charge | `charge_prepare`, `charge` | merchant | Takes the payment in one step, without escrow (mode `charge`) |
| Capture | `capture_prepare`, `capture` | merchant | Moves escrowed funds to the merchant, all or in part |
| Void | `void_prepare`, `void` | merchant | Returns the escrow to the buyer, only before any capture |
| Release | `release_prepare`, `release` | either | Returns what was not captured to the buyer, after the authorization expired |
| Refund | `refund_prepare`, `refund` | merchant | Returns captured or charged funds, all or in part |
| Dispute | `dispute_prepare`, `dispute` | buyer | Opens a dispute. It moves no money |
| Close dispute | `close_dispute_prepare`, `close_dispute` | buyer | Closes it |

A **refund** has two prepares: the first returns a `signing_payload`, the second takes its signature and returns the transaction ([example](examples/03_refund.rs)).

A wallet that broadcasts by itself (MetaMask) reports the hash instead of submitting: `submit_by_hash`.

```rust,no_run
use rail0::*;

async fn settled(merchant: &Rail0Client, id: &str) -> Result<()> {
    // 300 s, one read every 3 s. Set `timeout` and `interval` to change it.
    let payment = merchant.payments.wait_until_settled(id, &WaitOptions::default()).await?;
    println!("{} {:?}", payment.status, payment.last_error_code); // settled does not mean successful
    Ok(())
}
```

It reads the payment until `in_flight` is false. Network errors, 429 and 5xx are tolerated until the timeout. Then it returns `Rail0Error::WaitTimeout`, with the `last` payment read: the operation may still complete. `payouts.wait_until_settled` does the same until a payout is `Confirmed` or `Failed`. To stop earlier, drop the future.

An id is the payment's uuid or its `rail0_id`. The last argument of a create and of a prepare is an idempotency key: pass one when you may repeat the call. Without it, a prepare repeated after the first transaction was sent opens a second one.

## Amounts

You **send** human decimals (`"50.00"`) and **read** base units (`"50000000"`). Filters and `min_amount` are in base units too.

```rust
use rail0::{format_amount, to_base_units};

assert_eq!(to_base_units("1.50", 6).unwrap(), "1500000");
assert_eq!(format_amount("1500000", 6), "1.5");
```

`to_base_units` refuses more decimals than the token has, trailing zeros aside. Payments carry their token's `decimals`.

## Signing

| Function | Signs |
| --- | --- |
| `sign_payment(key, payment, amount)` | The buyer's authorization, from `payments.create` |
| `sign_refund(key, prepared, payment, amount)` | The merchant's authorization, from the first `refund_prepare` |
| `sign_transaction(key, prepared, payment, operation, amount, max_fee_wei)` | The transaction of any prepare |
| `sign_payout_transaction(key, payout, checks)` | The transfer of a payout |
| `sign_signing_payload(key, payload, payment, amount)` | Any `signing_payload` |
| `sign_transfer_with_authorization`, `sign_receive_with_authorization` | An EIP-3009 message of your own, unchecked |

**What the gateway prepares is checked before your key signs it.** A compromised or misconfigured endpoint could otherwise have it sign anything: an authorization for the whole balance, a capture instead of a void. The signers compare chain, sender, recipient, function, payment id and amount with the payment you hold and the amount you typed, and return `Rail0Error::RefusedToSign` on the first difference, or when something cannot be compared. They add no request.

- `amount` is required for a capture and a refund. Pass it to `sign_payment` too.
- The recipient is compared with the payment's `rail0_contract`, which comes from the same gateway: pin the contract address yourself if you need more.
- `max_fee_wei` caps the network fee: the last argument of `sign_transaction`, and a field of `PayoutChecks`. It is compared with gas limit × maximum fee per gas, in the base unit of the chain's native token. On Arc that is USDC with 18 decimals: `Some(200_000_000_000_000_000)` is 0.20 USDC. Leave a margin: a busy chain raises the maximum, and a limit that is too low refuses to sign. With `None` the fee is not checked.
- For a wallet that signs and sends by itself (a browser wallet), run the checks alone: `verify_signing_payload`, `verify_unsigned_transaction`, `verify_payout_transaction`.

### Keys held elsewhere: KMS, HSM, remote signer

The private key never has to be in your process. Implement the `Signer` trait: `auth.login`, `prove_address`, `claim_with_key`, `revoke_all`, `payouts.sign_and_submit` and `payouts.prepare_and_submit` take any signer, a `PrivateKey` included. The signing functions have an async twin that ends in `_with`: `sign_payment_with`, `sign_refund_with`, `sign_transaction_with`, `sign_payout_transaction_with`, `sign_signing_payload_with`.

```rust,no_run
use rail0::*;
# struct KmsClient;
# impl KmsClient {
#     async fn sign(&self, _: &str, _: &[u8]) -> Result<Vec<u8>, std::io::Error> { Ok(vec![]) }
# }

struct Kms {
    client: KmsClient, // your service's client
    key_id: String,
    address: String, // the address of the key
}

impl Signer for Kms {
    fn address(&self) -> String {
        self.address.clone()
    }

    // Already hashed: sign it as it is. On AWS KMS: MessageType DIGEST, ECDSA_SHA_256, on an
    // ECC_SECG_P256K1 key.
    async fn sign_digest(&self, digest: &[u8; 32]) -> Result<Vec<u8>, SignerError> {
        Ok(self.client.sign(&self.key_id, digest).await?)
    }
}

async fn authorize(merchant: &Rail0Client, kms: &Kms, id: &str) -> Result<()> {
    merchant.auth.login(kms, "api.rail0.xyz", 1).await?;
    let payment = merchant.payments.get(id).await?;
    let prepared = merchant.payments.authorize_prepare(id, None).await?;
    let raw = sign_transaction_with(kms, &prepared, &payment, "authorize", None, None).await?;
    merchant.payments.authorize(id, &raw).await?;
    Ok(())
}
```

It may answer DER, `r‖s` or `r‖s‖v`: the recovery id and the low `s` are worked out here. The checks run first, so what fails them never reaches the signer. Every signature is compared with `address`: a wrong key, or a service that hashes the digest again, is a `Rail0Error::Signer` here instead of a failure at the gateway.

## Client

| Option | Default | |
| --- | --- | --- |
| `base_url` | | The gateway's URL |
| `headers` | none | Sent with every request |
| `timeout` | 30 s | For each attempt, its body included |
| `max_retries` | 0 | Extra attempts for READS, after a network error |
| `retry_delay` | 200 ms | Doubles each time |
| `retry_on_429` | false | Wait and repeat a rate-limited request |
| `retry_after_cap` | 60 s | The longest `Retry-After` to honor |
| `logger` | none | Called once per attempt |
| `client` | | Your own `reqwest::Client` |

**A write is never repeated after a network error.** It may have been carried out although no answer came back: read the payment or the payout before sending it again. A success whose body is lost, or is not what the call expects, is an error too.

`retry_on_429` covers writes too, because the gateway refuses those requests before running them. It is off by default since the wait holds the caller.

`set_auth_token(Some(token))` installs a session you kept, and `set_auth_token(None)` removes it.

`debug_logger()` prints one line per attempt. A logger of your own receives the **real** bodies as well, tokens and signed transactions included: leave them out of any log you keep. The `Debug` form of a `LogEntry`, of a `Session` and of the other types that hold a secret masks it.

### Sessions

`auth.login(key, domain, chain_id)` signs in and installs the token on the client. The chain is 1, or one the gateway has active. With a wallet that signs messages itself, build the text (`LOGIN_STATEMENT` is the statement of a login) with `build_siwe_message` and pass its signature to `auth.verify`, which installs the token too. Use a client per signed-in wallet: its clones share the session.

`auth.logout()` ends the client's session, `auth.revoke(token)` any token you hold, `auth.revoke_all(key, domain, chain_id)` every session of a wallet.

### Sign-up

```rust,no_run
use rail0::*;

async fn ask(client: &Rail0Client, wallet: &str) -> Result<()> {
    let request = SignupRequest {
        name: "Shop".into(),
        email: "shop@example.com".into(),
        address: wallet.into(),
    };
    client.auth.signup(&request).await?; // the gateway emails a link, whatever the address
    Ok(())
}

/// `token` is what follows the "#" of the link.
async fn claim(client: &Rail0Client, key: &PrivateKey, token: &str) -> Result<Session> {
    client.auth.claim_with_key(key, "api.rail0.xyz", 1, token, "2026-01").await
}
```

The claim is signed by the wallet the sign-up named. It creates the account and signs the client in, as `login` does. The last argument is the version of the terms the merchant accepted. With a wallet that signs messages itself, sign one with `CLAIM_STATEMENT` and pass it to `auth.claim`. Both calls are sent without the client's session. `signup` is a 404 where the gateway has sign-ups off.

### Errors

```rust,no_run
use rail0::*;

async fn capture(client: &Rail0Client, id: &str) {
    match client.payments.capture_prepare(id, "50.00", None).await {
        Ok(prepared) => println!("{:?}", prepared.unsigned_transaction),
        Err(Rail0Error::Api(err)) => {
            println!("{} {}", err.status, err.code); // branch on the code
            println!("{:?}", err.detail); // a sentence for the user
            println!("{:?}", err.hint()); // what to do next: also describe_error(code)
            println!("{:?}", err.retry_after); // on a 429
            println!("{:?}", err.body); // the whole answer: payout_in_progress adds the payout_id
        }
        Err(err) => println!("{err}"), // network, refused to sign, invalid input
    }
}
```

`err.code()` works on any `Rail0Error`, and is `None` when the gateway did not answer.

An error that is not the gateway's own, such as a proxy's page, has the code `unknown_error`.

`Rail0Error::UnexpectedResponse` is a success the SDK cannot use: not JSON, not a list where one belongs, or an object without its `id` or `token`. It has `status`, `method` and `path`. After a write, the operation may have been carried out: read the resource back before repeating it.

Enums keep a value added by a later gateway in `Unrecognized`, instead of failing the whole answer.

### Lists

A list returns a `Page`: `data`, and `meta` with `page`, `per_page`, `total` and `total_pages`. To read a whole collection, use `list_all` on payments and payouts. It reads by cursor, a page at a time, and takes the filters of `list` except `page`:

```rust,no_run
use rail0::*;

async fn open_payments(client: &Rail0Client) -> Result<()> {
    let filters = PaymentFilters {
        status: vec![PaymentStatus::Authorized, PaymentStatus::PartiallyCaptured],
        ..Default::default()
    };
    let mut payments = client.payments.list_all(&filters)?;
    while let Some(payment) = payments.next().await? {
        println!("{} {}", payment.rail0_id, payment.status);
    }
    Ok(())
}
```

`events.list_all` with `after` set to the last id you handled returns the events after it, and ends when none is waiting. To page payments or payouts by hand, start with `after: Some("".into())` and pass `meta.next_cursor` until it is `None`: without `after` there is no cursor.

`chains`, `tokens`, `payment_methods` and `analytics` return their answer as it is.

## Resources

| | |
| --- | --- |
| `client.auth` | `login`, `verify`, `get_nonce`, `prove_address`, `logout`, `revoke`, `revoke_all`, `signup`, `claim`, `claim_with_key` |
| `client.payments` | `create`, `list`, `list_all`, `get`, `wait_until_settled`, `update`, `sign`, `transactions`, `get_transaction`, `redrive`, `disputes`, the prepare and submit of each operation, and the generic `prepare`, `submit`, `submit_by_hash` |
| `client.disputes` | `list` |
| `client.payment_methods` | `by_account`, `by_address`: what a merchant accepts. No session needed |
| `client.accounts` | `get`, `update` |
| `client.wallets` | `list`, `get`, `create`, `update`, `delete`, `balances`, `add_token`, `remove_token`, `enable_token`, `disable_token` |
| `client.webhooks` | `list`, `create`, `get`, `update`, `delete`, `enable`, `disable`, `rotate_secret`, `reset_circuit`, `test`, `event_callbacks`, `redeliver` |
| `client.events` | `list`, `list_all`: the same events, to poll |
| `client.payout_destinations` | `list`, `create`, `get`, `update`, `delete`, `reserves`, `confirm`, `events` |
| `client.payouts` | `list`, `list_all`, `get`, `wait_until_settled`, `events`, `prepare`, `submit`, `resend`, `cancel`, `submit_by_hash`, `sign_and_submit`, `prepare_and_submit` |
| `client.analytics` | `summary`, `timeseries`, `breakdown` |
| `client.chains`, `client.tokens` | `list` |
| `client.health` | `get` |

`resolve_chain(&chains, "arc")` picks one of `chains.list` by slug or id.

### Webhooks

```rust
use rail0::verify_webhook_signature;

/// `body` is the bytes received, before any parsing; `header` reads a request header.
fn authentic<'a>(body: &[u8], header: impl Fn(&str) -> Option<&'a str>, secret: &str) -> bool {
    verify_webhook_signature(
        body,
        header("X-Rail0-Signature"),
        header("X-Rail0-Signature-Previous"), // during a rotation
        header("X-Rail0-Timestamp"),
        secret, // the webhook's shared_secret
    )
}
```

Answer 401 when it is false. A delivery older than 5 minutes is refused. After `rotate_secret`, deliveries also carry `X-Rail0-Signature-Previous`, signed with the old secret for a while: with both headers passed, the delivery is valid under either secret ([example](examples/05_webhooks.rs)).

### Payouts

```rust,no_run
use rail0::*;

async fn cash_out(client: &Rail0Client, key: &PrivateKey, to: &PayoutDestination) -> Result<Payout> {
    let request = PreparePayoutRequest {
        destination_id: to.id.clone(),
        amount: Some("250.00".into()),
        ..Default::default()
    };
    let checks = PayoutChecks {
        destination: Some(to),
        decimals: Some(6), // from your own records
        ..Default::default()
    };
    match client.payouts.prepare_and_submit(&request, key, &checks).await {
        // Signed: it may be on its way.
        Err(Rail0Error::PayoutSubmit { payout_id, .. }) => client.payouts.get(&payout_id).await,
        other => other,
    }
}
```

Preparing another payout after a `PayoutSubmit` error can pay twice. Show `PAYOUT_DETAILS_CONFIRMATION` to the merchant before creating a destination, and confirm it with a proof transfer before paying it ([example](examples/06_payouts.rs)).

### Dispute reasons

`DISPUTE_OPEN_REASONS` and `DISPUTE_CLOSE_REASONS` list the codes to send. `lookup_dispute_reason(value, DisputeSide::Open)` turns a code or its on-chain bytes32 into its description.

### Stablecoins

`STABLECOINS`, `chain_info`, `eip3009_tokens` and `eip2612_tokens` are a static table of addresses. What the gateway accepts is `client.tokens.list`, filtered by `active`.

## Development

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

`src/types.rs` and `src/dispute_reasons.rs` are generated from the gateway's OpenAPI: see [`gen/`](gen/README.md).

`tests/fixtures/ts_sdk_vectors.json` holds signatures made by the TypeScript SDK: the tests check that this one produces the same bytes.

## Releasing

A release is an approved pull request: merging it is what publishes. The flow is the one of the other rail0 SDKs.

1. Change pull requests target `release/milestone`, a branch cut from `main`, and are merged into it by the developer. One pull request, `release/milestone` into `main`, carries the release. It is merged with a merge commit, and `release/milestone` is never deleted.
2. Write a summary at the top of that pull request: what the release brings and what does not change. Then run `bin/release-prepare` on `release/milestone`, clean and pushed. It computes the version from the titles merged since the last tag (a breaking change is a major, `feat` a minor, anything else a patch), bumps `Cargo.toml` and `Cargo.lock`, and writes the title and the release notes. `bin/release-prepare minor` or `X.Y.Z` sets the version by hand, and `--dry-run` writes nothing.
3. Ask for the review **after** that commit: the approval must be on the final commit, from someone who neither opened the pull request nor wrote any of its changes.
4. On merge, [`release.yml`](.github/workflows/release.yml) checks the approval, runs the CI on the release commit, publishes to crates.io through Trusted Publishing (no API token exists), then creates the tag `vX.Y.Z`, the GitHub release and the Slack message.

The `New release version` check stays red on a pull request into `main` until it carries a new version. A merge that does not change the version releases nothing. If a run stops halfway, Actions → release → Run workflow, on `main`, resumes it: what is already published or tagged is skipped.

Version 0.1.0 was published by hand, because crates.io accepts a trusted publisher only for a crate that already exists. It has no tag and no GitHub release. Every later version goes through the workflow.

One-time settings (repository admins):

- environment `release`, which the workflow creates at its first run;
- on crates.io, the trusted publisher of `rail0-sdk`: owner `commercelayer`, repository `rail0-rust`, workflow `release.yml`, environment `release`;
- a tag ruleset on `v*`: block updates and deletions, restrict creation to GitHub Actions and admins;
- branch protection on `main`: a required review and the `check` job;
- the secret `PIPELINE_SLACK_CHANNEL_WEBHOOK_URL`. Without it the release goes through and no message is posted.

## License

MIT
