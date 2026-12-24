// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.28;

import {AuthCaptureEscrow} from "src/AuthCaptureEscrow.sol";
import {EIP712} from "solady/utils/EIP712.sol";
import {ReentrancyGuardTransient} from "solady/utils/ReentrancyGuardTransient.sol";
import {SignatureCheckerLib} from "solady/utils/SignatureCheckerLib.sol";
import {WebAuthn} from "solady/utils/WebAuthn.sol";

/// Keeps the waiting period of a protected checkout, so that no key has to be trusted with it.
///
/// A buyer's money sits in Coinbase's `AuthCaptureEscrow`, with this contract as the payment's
/// operator: the only address that may pay the shop or refund the buyer. What it allows:
///
/// - anyone may put a payment in, with the buyer's signature;
/// - anyone may pay the shop, but only once the hold has ended;
/// - during the hold the buyer, or a passkey named in the terms they signed, may cancel;
/// - during the hold the buyer's wallet, and nothing else, may pay the shop early.
///
/// The contract works out the hold itself. It has no owner, can't be changed or paused, and never
/// holds money. If nobody does anything, the buyer takes the money back from Coinbase's contract
/// after `authorizationExpiry`, at most `LONGEST` after paying.
///
/// Not audited. Don't use it with real money.
contract CheckoutHold is EIP712, ReentrancyGuardTransient {
    /// The passkeys that may cancel a payment; zeros for none. Their hash is the payment's `salt`,
    /// so the buyer signs them with everything else. A passkey can only send money back: which one
    /// a checkout page names is then harmless, even if someone has broken into the page.
    struct Keys {
        bytes32 buyerX;
        bytes32 buyerY;
        bytes32 guardianX;
        bytes32 guardianY;
        /// Random: makes every payment's salt different, and hides the keys until one is used.
        uint256 nonce;
    }

    /// What a buyer has spent lately. `level` drains evenly, by `DAILY_LIMIT` a day.
    struct Spending {
        uint128 level;
        uint64 since;
    }

    error BadSettings();
    /// Not a payment this contract takes: another operator, token, fee or fee receiver.
    error BadTerms();
    /// The escrow would expire before the shop can be paid, or lock the money for too long.
    error BadExpiry();
    error HoldRunning();
    /// No such payment here, or its hold is over, or it was already paid or refunded.
    error NotHeld();
    error NotBuyer();
    error WrongKeys();
    error BadPasskey();

    event Held(bytes32 indexed payment, address indexed buyer, address indexed shop, uint256 amount, uint256 releaseAt);
    /// `early`: the buyer asked for it before the hold ended.
    event Released(bytes32 indexed payment, bool early);
    event Cancelled(bytes32 indexed payment);

    AuthCaptureEscrow public immutable ESCROW;
    address public immutable COLLECTOR;
    address public immutable TOKEN;
    address public immutable FEE_RECEIVER;
    /// In hundredths of a percent, at most 1%.
    uint16 public immutable FEE_BPS;
    uint256 public immutable FIRST_ORDER_HOLD;
    uint256 public immutable LARGE_HOLD;
    /// An order over this amount is large.
    uint256 public immutable LARGE_OVER;
    uint256 public immutable DAILY_LIMIT;

    /// Time left to pay the shop between the end of a hold and the escrow's expiry.
    uint256 public constant TO_PAY = 12 hours;
    /// The longest a buyer's money can be out of their reach.
    uint256 public constant LONGEST = 30 days;

    /// When a held payment's hold ends; 0 if nothing is held.
    mapping(bytes32 payment => uint256) public releaseAt;
    /// Shops a buyer has been through a whole hold with, without cancelling or paying early.
    mapping(address buyer => mapping(address shop => bool)) public familiar;
    mapping(address buyer => Spending) public spending;

    constructor(
        address escrow,
        address collector,
        address token,
        address feeReceiver,
        uint16 feeBps,
        uint256 firstOrderHold,
        uint256 largeHold,
        uint256 largeOver,
        uint256 dailyLimit
    ) {
        if (
            escrow.code.length == 0 || collector.code.length == 0 || token.code.length == 0 || feeReceiver == address(0)
                || feeBps > 100 || largeHold == 0 || firstOrderHold < largeHold || firstOrderHold > LONGEST - TO_PAY
                || dailyLimit == 0 || dailyLimit > type(uint128).max
        ) revert BadSettings();
        ESCROW = AuthCaptureEscrow(escrow);
        COLLECTOR = collector;
        TOKEN = token;
        FEE_RECEIVER = feeReceiver;
        FEE_BPS = feeBps;
        FIRST_ORDER_HOLD = firstOrderHold;
        LARGE_HOLD = largeHold;
        LARGE_OVER = largeOver;
        DAILY_LIMIT = dailyLimit;
    }

    /// Puts a payment into escrow and starts its hold, or pays the shop at once if none applies.
    /// `signature` is the buyer's, over all of `info`.
    function pay(AuthCaptureEscrow.PaymentInfo calldata info, bytes calldata signature) external nonReentrant {
        if (
            info.operator != address(this) || info.token != TOKEN || info.feeReceiver != FEE_RECEIVER
                || info.minFeeBps != FEE_BPS || info.maxFeeBps != FEE_BPS
        ) revert BadTerms();
        uint256 end = block.timestamp + _hold(info);
        if (info.authorizationExpiry < end + TO_PAY || info.authorizationExpiry > block.timestamp + LONGEST) {
            revert BadExpiry();
        }
        bytes32 payment = ESCROW.getHash(info);
        emit Held(payment, info.payer, info.receiver, info.maxAmount, end);
        bool held = end > block.timestamp;
        if (held) releaseAt[payment] = end;
        ESCROW.authorize(info, info.maxAmount, COLLECTOR, signature);
        if (!held) _payShop(info, payment, false);
    }

    /// Pays the shop once the hold has ended.
    function release(AuthCaptureEscrow.PaymentInfo calldata info) external nonReentrant {
        bytes32 payment = ESCROW.getHash(info);
        uint256 end = releaseAt[payment];
        if (end == 0) revert NotHeld();
        if (block.timestamp < end) revert HoldRunning();
        familiar[info.payer][info.receiver] = true;
        _payShop(info, payment, false);
    }

    /// The buyer has what they paid for, and pays the shop before the hold ends: from their wallet,
    /// or with its signature on `digestToReleaseEarly`.
    function releaseEarly(AuthCaptureEscrow.PaymentInfo calldata info, bytes calldata signature) external nonReentrant {
        bytes32 payment = _held(info);
        _onlyBuyer(info.payer, digestToReleaseEarly(payment), signature);
        _payShop(info, payment, true);
    }

    /// The buyer cancels, from their wallet or with its signature on `digestToCancel`.
    function cancel(AuthCaptureEscrow.PaymentInfo calldata info, bytes calldata signature) external nonReentrant {
        bytes32 payment = _held(info);
        _onlyBuyer(info.payer, digestToCancel(payment), signature);
        _refund(info, payment);
    }

    /// The buyer or their guardian cancels with a passkey, whose challenge is `digestToCancel`.
    function cancelWithPasskey(
        AuthCaptureEscrow.PaymentInfo calldata info,
        Keys calldata keys,
        bool guardian,
        WebAuthn.WebAuthnAuth calldata auth
    ) external nonReentrant {
        bytes32 payment = _held(info);
        if (keccak256(abi.encode(keys)) != bytes32(info.salt)) revert WrongKeys();
        (bytes32 x, bytes32 y) = guardian ? (keys.guardianX, keys.guardianY) : (keys.buyerX, keys.buyerY);
        // The phone or laptop itself checks the site; here: this payment, and Face ID or a PIN.
        if (x | y == 0 || !WebAuthn.verify(abi.encode(digestToCancel(payment)), true, auth, x, y)) revert BadPasskey();
        _refund(info, payment);
    }

    function digestToCancel(bytes32 payment) public view returns (bytes32) {
        return _hashTypedData(keccak256(abi.encode(keccak256("Cancel(bytes32 payment)"), payment)));
    }

    function digestToReleaseEarly(bytes32 payment) public view returns (bytes32) {
        return _hashTypedData(keccak256(abi.encode(keccak256("ReleaseEarly(bytes32 payment)"), payment)));
    }

    /// Counts the order towards the buyer's spending, and returns how long it must be held.
    function _hold(AuthCaptureEscrow.PaymentInfo calldata info) internal returns (uint256 hold) {
        Spending storage s = spending[info.payer];
        uint256 drained = DAILY_LIMIT * (block.timestamp - s.since) / 1 days;
        uint256 level = (s.level > drained ? s.level - drained : 0) + info.maxAmount;
        bool over = level > DAILY_LIMIT;
        // A held order can still be cancelled, so it fills the limit up but never beyond.
        (s.level, s.since) = (uint128(over ? DAILY_LIMIT : level), uint64(block.timestamp));
        if (!familiar[info.payer][info.receiver]) return FIRST_ORDER_HOLD; // never shorter than LARGE_HOLD
        if (over || info.maxAmount > LARGE_OVER) return LARGE_HOLD;
    }

    /// The payment, if it is held and its hold is still running.
    function _held(AuthCaptureEscrow.PaymentInfo calldata info) internal view returns (bytes32 payment) {
        payment = ESCROW.getHash(info);
        if (block.timestamp >= releaseAt[payment]) revert NotHeld();
    }

    function _onlyBuyer(address buyer, bytes32 digest, bytes calldata signature) internal view {
        if (msg.sender != buyer && !SignatureCheckerLib.isValidSignatureNowCalldata(buyer, digest, signature)) {
            revert NotBuyer();
        }
    }

    function _payShop(AuthCaptureEscrow.PaymentInfo calldata info, bytes32 payment, bool early) internal {
        delete releaseAt[payment];
        emit Released(payment, early);
        ESCROW.capture(info, info.maxAmount, uint256(info.maxAmount) * FEE_BPS / 10_000, FEE_RECEIVER);
    }

    function _refund(AuthCaptureEscrow.PaymentInfo calldata info, bytes32 payment) internal {
        delete releaseAt[payment];
        emit Cancelled(payment);
        ESCROW.void(info);
    }

    function _domainNameAndVersion() internal pure override returns (string memory, string memory) {
        return ("Zeptoverse Checkout", "1");
    }

    /// Transient storage on every network, not only Ethereum's own: Base has it too.
    function _useTransientReentrancyGuardOnlyOnMainnet() internal pure override returns (bool) {
        return false;
    }
}
