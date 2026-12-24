// A Bitcoin wallet built on bip322-js and bitcoinjs-lib (not our code), standing in for Unisat,
// Xverse or Leather in tests: it signs text with BIP-322 "simple", or the old signmessage way.
import { Signer, BitcoinMessage } from 'bip322-js';
import * as bitcoin from 'bitcoinjs-lib';
import * as ecc from '@bitcoinerlab/secp256k1';
import { ECPairFactory } from 'ecpair';

bitcoin.initEccLib(ecc);
const ECPair = ECPairFactory(ecc);

export function wallet(secretHex, type) {
  const pair = ECPair.fromPrivateKey(Buffer.from(secretHex, 'hex'));
  const address = type === 'p2tr'
    ? bitcoin.payments.p2tr({ internalPubkey: pair.publicKey.subarray(1) }).address
    : bitcoin.payments.p2wpkh({ pubkey: pair.publicKey }).address;
  return {
    address,
    sign: (message) => String(Signer.sign(pair.toWIF(), address, message)),
    // 65 bytes: the header, r and s of the old "Bitcoin Signed Message" format.
    signLegacy: (message) => Buffer.from(BitcoinMessage.sign(message, Buffer.from(pair.privateKey), true)).toString('base64'),
  };
}
