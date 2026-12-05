// Browser bundle: derive Bitcoin addresses from an extended PUBLIC key (xpub/ypub/zpub). No private keys involved.
import { HDKey } from '@scure/bip32';
import { p2pkh, p2wpkh, p2sh, p2tr, NETWORK } from '@scure/btc-signer';
import { base58check } from '@scure/base';
import { sha256 } from '@noble/hashes/sha256';

const b58 = base58check(sha256);
const XPUB = 0x0488b21e;
const VERSIONS = { 0x0488b21e: 'xpub', 0x049d7cb2: 'ypub', 0x04b24746: 'zpub', 0x0488ade4: 'xprv', 0x049d7878: 'yprv', 0x04b2430c: 'zprv' };

function parse(ext) {
  const s = String(ext || '').trim();
  let raw;
  try { raw = b58.decode(s); } catch (e) { throw new Error('Not a valid extended public key (checksum).'); }
  if (raw.length !== 78) throw new Error('Not a valid extended public key (length).');
  const ver = ((raw[0] << 24) | (raw[1] << 16) | (raw[2] << 8) | raw[3]) >>> 0;
  const kind = VERSIONS[ver];
  if (!kind) throw new Error('Unsupported key type (only mainnet xpub / ypub / zpub).');
  if (kind.endsWith('prv')) throw new Error('This is a PRIVATE key. Never paste it anywhere – move your coins to a new wallet if you shared it.');
  const fixed = raw.slice(); fixed[0] = 0x04; fixed[1] = 0x88; fixed[2] = 0xb2; fixed[3] = 0x1e;
  return { kind, hd: HDKey.fromExtendedKey(b58.encode(fixed)) };
}

function addressFor(pub, type) {
  switch (type) {
    case 'p2pkh': return p2pkh(pub, NETWORK).address;
    case 'p2sh-p2wpkh': return p2sh(p2wpkh(pub, NETWORK), NETWORK).address;
    case 'p2wpkh': return p2wpkh(pub, NETWORK).address;
    case 'p2tr': return p2tr(pub.slice(1), undefined, NETWORK).address;  // BIP86 key-path
    default: throw new Error('unknown type');
  }
}

/** kind of the key + suggested script type */
export function inspect(ext) {
  const { kind, hd } = parse(ext);
  const suggested = kind === 'zpub' ? 'p2wpkh' : kind === 'ypub' ? 'p2sh-p2wpkh' : 'p2pkh';
  return { kind, depth: hd.depth, suggested };
}

/** derive addresses chain/index (chain 0 = receive, 1 = change) */
export function derive(ext, type, chain, from, count) {
  const { hd } = parse(ext);
  const out = [];
  const branch = hd.deriveChild(chain);
  for (let i = from; i < from + count; i++) {
    out.push({ chain, index: i, address: addressFor(branch.deriveChild(i).publicKey, type) });
  }
  return out;
}
