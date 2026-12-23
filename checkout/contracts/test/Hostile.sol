// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.28;

// Contracts for the attack tests only.

/// A dollar that takes no signatures seriously and calls back into whatever it is told to while
/// money moves.
contract HostileUsd {
    bytes32 public constant DOMAIN_SEPARATOR = 0;
    mapping(address => uint256) public balanceOf;
    address target;
    bytes data;
    /// How many call backs were made, and how many went through.
    uint256 public tried;
    uint256 public worked;

    function mint(address to, uint256 value) external {
        balanceOf[to] += value;
    }

    function arm(address target_, bytes calldata data_) external {
        (target, data, tried, worked) = (target_, data_, 0, 0);
    }

    function transfer(address to, uint256 value) external returns (bool) {
        balanceOf[msg.sender] -= value;
        balanceOf[to] += value;
        if (target != address(0)) {
            (bool ok,) = target.call(data);
            tried++;
            if (ok) worked++;
        }
        return true;
    }

    function receiveWithAuthorization(address from, address to, uint256 value, uint256, uint256, bytes32, bytes memory)
        external
    {
        balanceOf[from] -= value;
        balanceOf[to] += value;
    }
}

/// A smart wallet with one owner, whose signatures are checked by asking it (ERC-1271).
contract SmartWallet {
    address immutable owner;

    constructor(address owner_) {
        owner = owner_;
    }

    function isValidSignature(bytes32 hash, bytes calldata s) external view returns (bytes4) {
        bool ok = s.length == 65 && ecrecover(hash, uint8(s[64]), bytes32(s[:32]), bytes32(s[32:64])) == owner;
        return ok ? this.isValidSignature.selector : bytes4(0);
    }
}

/// The part of the public Multicall3 that Coinbase's collector uses for new smart wallets. It lets
/// whoever submits a payment run any call in the middle of it.
contract Multicall {
    struct Call {
        address target;
        bytes callData;
    }

    struct Result {
        bool success;
        bytes returnData;
    }

    uint256 public tried;
    uint256 public worked;

    function tryAggregate(bool, Call[] calldata calls) external payable returns (Result[] memory out) {
        out = new Result[](calls.length);
        for (uint256 i; i < calls.length; i++) {
            (out[i].success, out[i].returnData) = calls[i].target.call(calls[i].callData);
            tried++;
            if (out[i].success) worked++;
        }
    }
}
