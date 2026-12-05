const fs = require('fs'); global.window = global;
eval(fs.readFileSync(__dirname + '/rj-btc-derive.js', 'utf8') + ';global.RJBtc=RJBtc;');
const ok = (got, want, name) => console.log((got === want ? 'PASS ' : 'FAIL ') + name + ' ' + got);
// BIP84 vector (mnemonic "abandon ... about"), m/84'/0'/0'
const z = 'zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs';
ok(RJBtc.inspect(z).suggested, 'p2wpkh', 'zpub type');
ok(RJBtc.derive(z, 'p2wpkh', 0, 0, 1)[0].address, 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu', 'BIP84 receive 0');
ok(RJBtc.derive(z, 'p2wpkh', 0, 1, 1)[0].address, 'bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g', 'BIP84 receive 1');
ok(RJBtc.derive(z, 'p2wpkh', 1, 0, 1)[0].address, 'bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el', 'BIP84 change 0');
// BIP49 vector m/49'/0'/0' (same mnemonic)
const y = 'ypub6Ww3ibxVfGzLrAH1PNcjyAWenMTbbAosGNB6VvmSEgytSER9azLDWCxoJwW7Ke7icmizBMXrzBx9979FfaHxHcrArf3zbeJJJUZPf663zsP';
ok(RJBtc.derive(y, 'p2sh-p2wpkh', 0, 0, 1)[0].address, '37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf', 'BIP49 receive 0');
// BIP86 vector m/86'/0'/0'
const x = 'xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ';
ok(RJBtc.derive(x, 'p2tr', 0, 0, 1)[0].address, 'bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr', 'BIP86 receive 0');
// BIP44 m/44'/0'/0' same mnemonic -> 1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA
const x44 = 'xpub6BosfCnifzxcFwrSzQiqu2DBVTshkCXacvNsWGYJVVhhawA7d4R5WSWGFNbi8Aw6ZRc1brxMyWMzG3DSSSSoekkudhUd9yLb6qx39T9nMdj';
ok(RJBtc.derive(x44, 'p2pkh', 0, 0, 1)[0].address, '1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA', 'BIP44 receive 0');
try { RJBtc.inspect('xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi'); console.log('FAIL xprv accepted'); }
catch (e) { console.log('PASS xprv rejected: ' + e.message); }
try { RJBtc.inspect('zpub123'); } catch (e) { console.log('PASS garbage rejected: ' + e.message); }
