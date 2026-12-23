//! Drives Coinbase's Commerce Payments escrow (`AuthCaptureEscrow` v1.1.0) over Ethereum JSON-RPC.
//!
//! Test networks only: `connect` refuses every chain except a local one (31337) and Base Sepolia
//! (84532). The operator key can release or refund payments it operates, and nothing else.
use crate::escrow::{Escrow, EscrowError, PaymentId, PaymentInfo, PaymentState};
use crate::Addr;
use k256::ecdsa::SigningKey;
use serde_json::{json, Value};
use sha3::{Digest, Keccak256};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

pub const LOCAL: u64 = 31337;
pub const BASE_SEPOLIA: u64 = 84532;
/// The published v1.1.0 addresses, the same on Base and Base Sepolia.
pub const ESCROW_V1_1: Addr = addr("f96815976523E00e65Be8f34cA5e64b4f41EB19c");
pub const ERC3009_COLLECTOR_V1_1: Addr = addr("8612dfdc421f80336cd14E8EF9cb1E765dB5ab88");
/// Circle's test USDC on Base Sepolia.
pub const USDC_BASE_SEPOLIA: Addr = addr("036CbD53842c5426634e7929541eC2318f3dCF7e");

const INFO: &str = "(address,address,address,address,uint120,uint48,uint48,uint48,uint16,uint16,address,uint256)";
const INFO_TYPE: &str = "PaymentInfo(address operator,address payer,address receiver,address token,uint120 maxAmount,uint48 preApprovalExpiry,uint48 authorizationExpiry,uint48 refundExpiry,uint16 minFeeBps,uint16 maxFeeBps,address feeReceiver,uint256 salt)";

const fn addr(s: &str) -> Addr {
    let b = s.as_bytes();
    assert!(b.len() == 40);
    let mut out = [0u8; 20];
    let mut i = 0;
    while i < 40 {
        let d = match b[i] {
            c @ b'0'..=b'9' => c - b'0',
            c @ b'a'..=b'f' => c - b'a' + 10,
            c @ b'A'..=b'F' => c - b'A' + 10,
            _ => panic!("not hex"),
        };
        out[i / 2] = out[i / 2] << 4 | d;
        i += 1;
    }
    Addr(out)
}

pub fn keccak(b: &[u8]) -> [u8; 32] {
    Keccak256::digest(b).into()
}

pub fn address_of(key: &SigningKey) -> Addr {
    let p = key.verifying_key().to_sec1_point(false);
    Addr(keccak(&p.as_bytes()[1..])[12..].try_into().unwrap())
}

/// Signs a 32-byte digest the way Ethereum contracts check it: r, s, v.
pub fn sign_digest(key: &SigningKey, digest: &[u8; 32]) -> [u8; 65] {
    let (s, id) = key.sign_prehash_recoverable(digest);
    let mut out = [0u8; 65];
    out[..64].copy_from_slice(&s.to_bytes());
    out[64] = 27 + id.to_byte();
    out
}

/// The first four bytes that name a contract function or error.
fn selector(signature: &str) -> [u8; 4] {
    keccak(signature.as_bytes())[..4].try_into().unwrap()
}
pub fn word(n: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&n.to_be_bytes());
    w
}
pub fn word_addr(a: Addr) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(&a.0);
    w
}
/// A contract call: the function, then 32-byte words.
pub fn call_data(signature: &str, words: &[[u8; 32]]) -> Vec<u8> {
    let mut d = selector(signature).to_vec();
    words.iter().for_each(|w| d.extend(w));
    d
}

fn info_words(i: &PaymentInfo) -> Vec<[u8; 32]> {
    vec![
        word_addr(i.operator),
        word_addr(i.payer),
        word_addr(i.receiver),
        word_addr(i.token),
        word(i.max_amount),
        word(i.pre_approval_expiry),
        word(i.authorization_expiry),
        word(i.refund_expiry),
        word(i.min_fee_bps as u64),
        word(i.max_fee_bps as u64),
        word_addr(i.fee_receiver),
        i.salt,
    ]
}

fn rlp_bytes(b: &[u8]) -> Vec<u8> {
    if b.len() == 1 && b[0] < 0x80 {
        return b.to_vec();
    }
    [rlp_head(0x80, b.len()), b.to_vec()].concat()
}
fn rlp_head(base: u8, len: usize) -> Vec<u8> {
    if len < 56 {
        return vec![base + len as u8];
    }
    let n = trim(&(len as u64).to_be_bytes());
    [vec![base + 55 + n.len() as u8], n].concat()
}
fn trim(b: &[u8]) -> Vec<u8> {
    b.iter().copied().skip_while(|&x| x == 0).collect()
}
fn rlp_num(n: u128) -> Vec<u8> {
    rlp_bytes(&trim(&n.to_be_bytes()))
}
fn rlp_list(items: &[Vec<u8>]) -> Vec<u8> {
    let body = items.concat();
    [rlp_head(0xc0, body.len()), body].concat()
}

/// Why the node didn't do what we asked.
enum Fail {
    /// The contract refused, with its error data if the node gave it.
    Reverted(Vec<u8>),
    /// No usable answer; the step may or may not have happened.
    Unknown(String),
}

/// A JSON-RPC connection to one node.
pub struct Rpc {
    agent: ureq::Agent,
    url: String,
}

impl Rpc {
    pub fn new(url: &str) -> Rpc {
        let agent = ureq::Agent::config_builder().timeout_global(Some(Duration::from_secs(20))).http_status_as_error(false).build().into();
        Rpc { agent, url: url.to_string() }
    }

    fn request(&self, method: &str, params: Value) -> Result<Value, Fail> {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string();
        let lost = |e: String| Fail::Unknown(format!("{method}: {e}"));
        let mut r = self.agent.post(&self.url).header("content-type", "application/json").send(&body).map_err(|e| lost(e.to_string()))?;
        let text = r.body_mut().read_to_string().map_err(|e| lost(e.to_string()))?;
        let v: Value = serde_json::from_str(&text).map_err(|_| lost(format!("HTTP {} without JSON", r.status())))?;
        if let Some(e) = v.get("error") {
            // Only a revert is a definite "no". Anything else (busy, rate limited) is not.
            let data = e["data"].as_str().or(e["data"]["data"].as_str()).and_then(unhex);
            let msg = e["message"].as_str().unwrap_or("");
            return Err(match data {
                Some(d) => Fail::Reverted(d),
                None if msg.contains("execution reverted") => Fail::Reverted(Vec::new()),
                None => lost(e.to_string()),
            });
        }
        v.get("result").cloned().ok_or_else(|| lost("no result".into()))
    }

    pub fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        self.request(method, params).map_err(|f| match f {
            Fail::Reverted(d) => format!("{method}: reverted 0x{}", hex::encode(d)),
            Fail::Unknown(e) => e,
        })
    }

    fn number(&self, method: &str, params: Value) -> Result<u64, Fail> {
        let v = self.request(method, params)?;
        as_u64(&v).ok_or_else(|| Fail::Unknown(format!("{method}: unexpected answer {v}")))
    }

    /// Reads from a contract at the latest block.
    pub fn read(&self, to: Addr, data: &[u8]) -> Result<Vec<u8>, String> {
        let v = self.call("eth_call", json!([{"to": to.to_string(), "data": hex0x(data)}, "latest"]))?;
        v.as_str().and_then(unhex).ok_or_else(|| format!("eth_call: unexpected answer {v}"))
    }

    pub fn balance(&self, token: Addr, of: Addr) -> Result<u64, String> {
        let out = self.read(token, &call_data("balanceOf(address)", &[word_addr(of)]))?;
        read_word(&out, 0).ok_or_else(|| "balance doesn't fit".into())
    }

    /// The latest block's time: the only clock the contract knows.
    pub fn now(&self) -> Result<u64, String> {
        let b = self.call("eth_getBlockByNumber", json!(["latest", false]))?;
        as_u64(&b["timestamp"]).ok_or_else(|| "block without a timestamp".into())
    }
}

fn hex0x(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}
fn unhex(s: &str) -> Option<Vec<u8>> {
    hex::decode(s.strip_prefix("0x")?).ok()
}
fn as_u64(v: &Value) -> Option<u64> {
    u64::from_str_radix(v.as_str()?.strip_prefix("0x")?, 16).ok()
}
/// The `i`-th word of a contract's answer, if it fits 64 bits.
fn read_word(b: &[u8], i: usize) -> Option<u64> {
    let w = b.get(i * 32..i * 32 + 32)?;
    w[..24].iter().all(|&x| x == 0).then(|| u64::from_be_bytes(w[24..].try_into().unwrap()))
}

/// Sends signed transactions from one key.
pub struct Wallet {
    key: SigningKey,
    pub address: Addr,
    chain_id: u64,
    /// How long to wait for a transaction to be included before giving up on the answer.
    pub wait: Duration,
}

impl Wallet {
    pub fn new(key: SigningKey, chain_id: u64) -> Wallet {
        Wallet { address: address_of(&key), key, chain_id, wait: Duration::from_secs(60) }
    }

    /// Sends one transaction and waits until it is in a block. `to` is `None` to deploy.
    fn send(&self, rpc: &Rpc, to: Option<Addr>, data: &[u8]) -> Result<Value, Fail> {
        let from = self.address.to_string();
        let mut tx = json!({"from": from, "data": hex0x(data)});
        if let Some(t) = to {
            tx["to"] = json!(t.to_string());
        }
        // A dry run first: a refusal here costs nothing and says why.
        let gas = rpc.number("eth_estimateGas", json!([tx]))?;
        let nonce = rpc.number("eth_getTransactionCount", json!([from, "pending"]))?;
        let tip = rpc.number("eth_maxPriorityFeePerGas", json!([]))?;
        let max_fee = rpc.number("eth_gasPrice", json!([]))?.saturating_mul(2).saturating_add(tip);
        let mut fields = vec![
            rlp_num(self.chain_id as u128),
            rlp_num(nonce as u128),
            rlp_num(tip as u128),
            rlp_num(max_fee as u128),
            rlp_num(gas as u128 * 12 / 10),
            rlp_bytes(to.as_ref().map_or(&[], |t| &t.0)),
            rlp_num(0),
            rlp_bytes(data),
            rlp_list(&[]),
        ];
        let digest = keccak(&[&[2u8][..], &rlp_list(&fields)].concat());
        let sig = sign_digest(&self.key, &digest);
        fields.extend([rlp_num((sig[64] - 27) as u128), rlp_bytes(&trim(&sig[..32])), rlp_bytes(&trim(&sig[32..64]))]);
        let raw = [&[2u8][..], &rlp_list(&fields)].concat();
        // Our own hash, so a lost answer to the send can still be followed up.
        let hash = hex0x(&keccak(&raw));
        let sent = rpc.request("eth_sendRawTransaction", json!([hex0x(&raw)]));
        let start = Instant::now();
        let mut pause = Duration::from_millis(10);
        loop {
            if let Ok(r) = rpc.request("eth_getTransactionReceipt", json!([hash])) {
                match r["status"].as_str() {
                    Some("0x1") => return Ok(r),
                    Some(_) => return Err(Fail::Reverted(Vec::new())),
                    None => {}
                }
            }
            if start.elapsed() > self.wait {
                let why = match sent {
                    Err(Fail::Unknown(e)) => e,
                    _ => "not in a block yet".into(),
                };
                return Err(Fail::Unknown(format!("transaction {hash}: {why}")));
            }
            std::thread::sleep(pause);
            pause = (pause * 2).min(Duration::from_secs(1));
        }
    }

    pub fn transact(&self, rpc: &Rpc, to: Addr, data: &[u8]) -> Result<(), EscrowError> {
        self.send(rpc, Some(to), data).map(|_| ()).map_err(|f| explain(&f))
    }

    pub fn deploy(&self, rpc: &Rpc, code: &[u8]) -> Result<Addr, String> {
        let r = self.send(rpc, None, code).map_err(|f| format!("{:?}", explain(&f)))?;
        let a = r["contractAddress"].as_str().and_then(unhex).ok_or("no contract address")?;
        Ok(Addr(a.try_into().map_err(|_| "bad contract address")?))
    }
}

/// The contract's own errors, by name.
fn explain(f: &Fail) -> EscrowError {
    let Fail::Reverted(d) = f else { return EscrowError::Unavailable };
    let known = [
        ("InvalidSender(address,address)", EscrowError::NotOperator),
        ("ZeroAmount()", EscrowError::ZeroAmount),
        ("ExceedsMaxAmount(uint256,uint256)", EscrowError::OverMax),
        ("AfterPreApprovalExpiry(uint48,uint48)", EscrowError::Expired),
        ("FeeAmountOutOfRange(uint256,uint256,uint256)", EscrowError::FeeTooHigh),
        ("PaymentAlreadyCollected(bytes32)", EscrowError::AlreadyExists),
        ("AfterAuthorizationExpiry(uint48,uint48)", EscrowError::Expired),
        ("BeforeAuthorizationExpiry(uint48,uint48)", EscrowError::NotExpired),
        ("InsufficientAuthorization(bytes32,uint256,uint256)", EscrowError::OverCapturable),
        ("ZeroAuthorization(bytes32)", EscrowError::NothingHeld),
    ];
    known.iter().find(|(s, _)| d.get(..4) == Some(&selector(s)[..])).map_or(EscrowError::Rejected, |k| k.1)
}

/// Where the contracts live.
#[derive(Clone, Copy, Debug)]
pub struct Contracts {
    pub escrow: Addr,
    pub collector: Addr,
}

impl Contracts {
    pub const V1_1: Contracts = Contracts { escrow: ESCROW_V1_1, collector: ERC3009_COLLECTOR_V1_1 };

    /// The escrow's id for these terms: `getHash` in the contract, computed here.
    pub fn payment_id(&self, chain_id: u64, i: &PaymentInfo) -> PaymentId {
        let inner = keccak(&[vec![keccak(INFO_TYPE.as_bytes())], info_words(i)].concat().concat());
        keccak(&[word(chain_id), word_addr(self.escrow), inner].concat())
    }

    /// What the buyer's wallet signs to pay: USDC's `ReceiveWithAuthorization`, whose nonce is the
    /// hash of the payment's terms, so the signature fits no other terms.
    pub fn buyer_digest(&self, rpc: &Rpc, chain_id: u64, i: &PaymentInfo) -> Result<[u8; 32], String> {
        let domain = rpc.read(i.token, &call_data("DOMAIN_SEPARATOR()", &[]))?;
        if domain.len() != 32 {
            return Err("the token has no DOMAIN_SEPARATOR".into());
        }
        let nonce = self.payment_id(chain_id, &PaymentInfo { payer: Addr([0; 20]), ..i.clone() });
        let typ = keccak(b"ReceiveWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)");
        let body = keccak(&[typ, word_addr(i.payer), word_addr(self.collector), word(i.max_amount), word(0), word(i.pre_approval_expiry), nonce].concat());
        Ok(keccak(&[&b"\x19\x01"[..], &domain, &body].concat()))
    }

    pub fn reclaim_call(&self, i: &PaymentInfo) -> Vec<u8> {
        call_data(&format!("reclaim({INFO})"), &info_words(i))
    }
}

/// The real escrow, driven by one operator key.
pub struct ChainEscrow {
    pub rpc: Rpc,
    pub wallet: Wallet,
    pub contracts: Contracts,
    pub chain_id: u64,
    known: BTreeMap<PaymentId, PaymentInfo>,
}

impl ChainEscrow {
    pub fn connect(url: &str, key: SigningKey, contracts: Contracts) -> Result<ChainEscrow, String> {
        let rpc = Rpc::new(url);
        let id = rpc.call("eth_chainId", json!([]))?;
        let chain_id = as_u64(&id).ok_or("bad chain id")?;
        if chain_id != LOCAL && chain_id != BASE_SEPOLIA {
            return Err(format!("chain {chain_id} is not a test network this prototype allows"));
        }
        for a in [contracts.escrow, contracts.collector] {
            if rpc.call("eth_getCode", json!([a.to_string(), "latest"]))?.as_str().is_none_or(|c| c.len() <= 2) {
                return Err(format!("no contract at {a}"));
            }
        }
        Ok(ChainEscrow { rpc, wallet: Wallet::new(key, chain_id), contracts, chain_id, known: BTreeMap::new() })
    }

    /// Moves the buyer's money into escrow, using the signature their wallet made over the terms.
    /// On `Unavailable`, ask `payment` whether it arrived before trying again.
    pub fn authorize(&mut self, info: &PaymentInfo, amount: u64, buyer_sig: &[u8]) -> Result<PaymentId, EscrowError> {
        let id = self.remember(info);
        let mut words = info_words(info);
        words.extend([word(amount), word_addr(self.contracts.collector), word(15 * 32), word(buyer_sig.len() as u64)]);
        let mut data = call_data(&format!("authorize({INFO},uint256,address,bytes)"), &words);
        data.extend(buyer_sig);
        data.resize(4 + (data.len() - 4).next_multiple_of(32), 0);
        self.wallet.transact(&self.rpc, self.contracts.escrow, &data)?;
        Ok(id)
    }

    fn info(&self, caller: Addr, id: PaymentId) -> Result<&PaymentInfo, EscrowError> {
        if caller != self.wallet.address {
            return Err(EscrowError::NotOperator);
        }
        self.known.get(&id).ok_or(EscrowError::Unknown)
    }
}

impl Escrow for ChainEscrow {
    fn remember(&mut self, info: &PaymentInfo) -> PaymentId {
        let id = self.contracts.payment_id(self.chain_id, info);
        self.known.insert(id, info.clone());
        id
    }

    fn payment(&self, id: PaymentId) -> Result<Option<PaymentState>, EscrowError> {
        let Some(info) = self.known.get(&id) else { return Ok(None) };
        let out = self.rpc.read(self.contracts.escrow, &call_data("paymentState(bytes32)", &[id])).map_err(|_| EscrowError::Unavailable)?;
        let n = |i| read_word(&out, i).ok_or(EscrowError::Unavailable);
        let (collected, held, captured) = (n(0)?, n(1)?, n(2)?);
        Ok((collected == 1).then(|| PaymentState { info: info.clone(), held, captured }))
    }

    /// `now` isn't used: the contract goes by its own block time.
    fn capture(&mut self, caller: Addr, id: PaymentId, amount: u64, fee: u64, _now: u64) -> Result<(), EscrowError> {
        let i = self.info(caller, id)?;
        let mut words = info_words(i);
        words.extend([word(amount), word(fee), word_addr(i.fee_receiver)]);
        let data = call_data(&format!("capture({INFO},uint256,uint256,address)"), &words);
        self.wallet.transact(&self.rpc, self.contracts.escrow, &data)
    }

    fn void(&mut self, caller: Addr, id: PaymentId) -> Result<(), EscrowError> {
        let data = call_data(&format!("void({INFO})"), &info_words(self.info(caller, id)?));
        self.wallet.transact(&self.rpc, self.contracts.escrow, &data)
    }
}
