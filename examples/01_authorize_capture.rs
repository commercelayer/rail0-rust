//! Escrow flow: create, sign, authorize, capture.
//!
//! Each party acts from its own session: the buyer creates and signs the payment, the merchant
//! authorizes it (funds to escrow) and captures it (escrow to merchant). Instead of a capture, the
//! merchant can void it; once the authorization has expired, either party can release it.

use rail0::*;

const BASE_URL: &str = "https://api.rail0.xyz";
const DOMAIN: &str = "api.rail0.xyz";
const AMOUNT: &str = "50.00";

// Public Hardhat test keys. Never put a real key in the code.
const BUYER_KEY: &str = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const MERCHANT_KEY: &str = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";

fn client() -> Rail0Client {
    Rail0Client::new(ClientOptions {
        base_url: BASE_URL.into(),
        ..Default::default()
    })
}

#[tokio::main]
async fn main() -> Result<()> {
    let (buyer_key, merchant_key): (PrivateKey, PrivateKey) =
        (BUYER_KEY.parse()?, MERCHANT_KEY.parse()?);
    let (buyer, merchant) = (client(), client());
    buyer.auth.login(&buyer_key, DOMAIN, 1).await?;
    merchant.auth.login(&merchant_key, DOMAIN, 1).await?;

    // 1. The buyer creates the payment and signs its authorization.
    let request = CreatePaymentRequest {
        chain_id: 5042002, // Arc Testnet
        mode: PaymentMode::Authorize,
        amount: AMOUNT.into(),
        token: "0x3600000000000000000000000000000000000000".into(), // USDC
        payer: buyer_key.address(),
        payee: merchant_key.address(),
        ..Default::default()
    };
    let created = buyer.payments.create(&request, None).await?;
    let id = &created.rail0_id;
    let signature = sign_payment(&buyer_key, &created, Some(AMOUNT))?;
    buyer.payments.sign(id, &signature.to_hex()).await?;

    // 2. The merchant authorizes. The payment is what the transaction is checked against.
    let payment = merchant.payments.get(id).await?;
    let prepared = merchant.payments.authorize_prepare(id, None).await?;
    let operation = TransactionOperation::Authorize;
    let raw = sign_transaction(&merchant_key, &prepared, &payment, operation, None, None)?;
    merchant.payments.authorize(id, &raw).await?;
    let wait = WaitOptions::default();
    let authorized = merchant.payments.wait_until_settled(id, &wait).await?;
    if authorized.status != PaymentStatus::Authorized {
        // Settled does not mean successful.
        panic!("not authorized: {:?}", authorized.last_error_code);
    }

    // 3. The merchant captures, once the goods are on their way.
    let prepared = merchant.payments.capture_prepare(id, AMOUNT, None).await?;
    let operation = TransactionOperation::Capture;
    let raw = sign_transaction(
        &merchant_key,
        &prepared,
        &payment,
        operation,
        Some(AMOUNT),
        None,
    )?;
    merchant.payments.capture(id, &raw).await?;

    let captured = merchant.payments.wait_until_settled(id, &wait).await?;
    println!("{}", captured.status);
    Ok(())
}
