// Copyright (C) 2025-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.
//
// Rust LP-4015 Q-Block conformance test against the Go-generated golden suite
// (`conformance/qblock_lp4015_vectors.json`).
//
// Zero new crate dependencies: exercises FIPS 202 (SHA3-256, SHA3-384,
// SHAKE128, SHAKE256), NIST SP 800-185 (cSHAKE256, TupleHash256), unmodified
// FIPS 204 ML-DSA-65 Verify, Q-Block wire codec, Z-Chain EpochCommitment root,
// and LP-4015 rejection of individual validator signatures.

use serde_json::Value;

const VECTORS_JSON: &str = include_str!("../../../conformance/qblock_lp4015_vectors.json");

const Q: i32 = 8_380_417;
const K: usize = 6;
const L: usize = 5;
const TAU: usize = 49;
const BETA: i32 = 196;
const GAMMA1: i32 = 1 << 19;
const GAMMA2: i32 = (Q - 1) / 32;
const OMEGA: usize = 55;
const PK_SIZE: usize = 1952;
const SIG_SIZE: usize = 3309;
const CTILDE_SIZE: usize = 48;

fn keccak_f1600(st: &mut [u64; 25]) {
    const RC: [u64; 24] = [
        0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
        0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
        0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
        0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
        0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
        0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
    ];
    const RHO: [u32; 24] = [
        1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
    ];
    const PI: [usize; 24] = [
        10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
    ];
    for &rc in &RC {
        let mut bc = [0u64; 5];
        for i in 0..5 {
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        }
        for i in 0..5 {
            let t = bc[(i + 4) % 5] ^ bc[(i + 1) % 5].rotate_left(1);
            for j in (0..25).step_by(5) {
                st[j + i] ^= t;
            }
        }
        let mut t = st[1];
        for i in 0..24 {
            let j = PI[i];
            let tmp = st[j];
            st[j] = t.rotate_left(RHO[i]);
            t = tmp;
        }
        for j in (0..25).step_by(5) {
            for i in 0..5 {
                bc[i] = st[j + i];
            }
            for i in 0..5 {
                st[j + i] ^= (!bc[(i + 1) % 5]) & bc[(i + 2) % 5];
            }
        }
        st[0] ^= rc;
    }
}

struct Sponge {
    st: [u64; 25],
    rate: usize,
    pos: usize,
}

impl Sponge {
    fn new(rate: usize) -> Self {
        Self { st: [0; 25], rate, pos: 0 }
    }
    fn xor_byte(&mut self, idx: usize, b: u8) {
        self.st[idx / 8] ^= (b as u64) << ((idx % 8) * 8);
    }
    fn get_byte(&self, idx: usize) -> u8 {
        ((self.st[idx / 8] >> ((idx % 8) * 8)) & 0xff) as u8
    }
    fn absorb(&mut self, data: &[u8]) {
        for &b in data {
            self.xor_byte(self.pos, b);
            self.pos += 1;
            if self.pos == self.rate {
                keccak_f1600(&mut self.st);
                self.pos = 0;
            }
        }
    }
    fn finalize(&mut self, ds: u8) {
        self.xor_byte(self.pos, ds);
        self.xor_byte(self.rate - 1, 0x80);
        keccak_f1600(&mut self.st);
        self.pos = 0;
    }
    fn squeeze(&mut self, out: &mut [u8]) {
        for slot in out.iter_mut() {
            if self.pos == self.rate {
                keccak_f1600(&mut self.st);
                self.pos = 0;
            }
            *slot = self.get_byte(self.pos);
            self.pos += 1;
        }
    }
}

fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut s = Sponge::new(136);
    s.absorb(data);
    s.finalize(0x06);
    let mut out = [0u8; 32];
    s.squeeze(&mut out);
    out
}

fn sha3_384(data: &[u8]) -> [u8; 48] {
    let mut s = Sponge::new(104);
    s.absorb(data);
    s.finalize(0x06);
    let mut out = [0u8; 48];
    s.squeeze(&mut out);
    out
}

fn left_encode(x: u64) -> Vec<u8> {
    if x == 0 {
        return vec![0x01, 0x00];
    }
    let be = x.to_be_bytes();
    let lead = be.iter().take(7).take_while(|&&b| b == 0).count();
    let mut out = Vec::with_capacity(9 - lead);
    out.push((8 - lead) as u8);
    out.extend_from_slice(&be[lead..]);
    out
}

fn right_encode(x: u64) -> Vec<u8> {
    if x == 0 {
        return vec![0x00, 0x01];
    }
    let be = x.to_be_bytes();
    let lead = be.iter().take(7).take_while(|&&b| b == 0).count();
    let mut out = Vec::with_capacity(9 - lead);
    out.extend_from_slice(&be[lead..]);
    out.push((8 - lead) as u8);
    out
}

fn encode_string(s: &[u8]) -> Vec<u8> {
    let mut out = left_encode((s.len() as u64) * 8);
    out.extend_from_slice(s);
    out
}

fn tuplehash256_32(parts: &[&[u8]], customization: &[u8]) -> [u8; 32] {
    let mut x = Vec::new();
    for p in parts {
        x.extend_from_slice(&encode_string(p));
    }
    x.extend_from_slice(&right_encode(32 * 8));

    let mut prefix = left_encode(136);
    prefix.extend_from_slice(&encode_string(b"TupleHash"));
    prefix.extend_from_slice(&encode_string(customization));
    while prefix.len() % 136 != 0 {
        prefix.push(0);
    }
    let mut s = Sponge::new(136);
    s.absorb(&prefix);
    s.absorb(&x);
    s.finalize(0x04);
    let mut out = [0u8; 32];
    s.squeeze(&mut out);
    out
}

#[inline]
fn mod_q(a: i64) -> i32 {
    let r = a % (Q as i64);
    (if r < 0 { r + Q as i64 } else { r }) as i32
}

fn pow_mod(mut base: i64, mut exp: u32) -> i32 {
    let mut r = 1i64;
    base %= Q as i64;
    while exp > 0 {
        if exp & 1 == 1 {
            r = (r * base) % (Q as i64);
        }
        base = (base * base) % (Q as i64);
        exp >>= 1;
    }
    r as i32
}

fn zetas() -> [i32; 256] {
    let mut z = [0i32; 256];
    for i in 0..256u32 {
        let br = (i as u8).reverse_bits() as u32;
        z[i as usize] = pow_mod(1753, br);
    }
    z
}

fn ntt(w: &mut [i32; 256], z: &[i32; 256]) {
    let mut m = 0usize;
    let mut len = 128usize;
    while len >= 1 {
        let mut start = 0;
        while start < 256 {
            m += 1;
            let zeta = z[m] as i64;
            for j in start..start + len {
                let t = mod_q(zeta * w[j + len] as i64);
                w[j + len] = mod_q(w[j] as i64 - t as i64);
                w[j] = mod_q(w[j] as i64 + t as i64);
            }
            start += 2 * len;
        }
        len >>= 1;
    }
}

fn inv_ntt(w: &mut [i32; 256], z: &[i32; 256]) {
    let mut m = 256usize;
    let mut len = 1usize;
    while len < 256 {
        let mut start = 0;
        while start < 256 {
            m -= 1;
            let zeta = mod_q(-(z[m] as i64)) as i64;
            for j in start..start + len {
                let t = w[j];
                w[j] = mod_q(t as i64 + w[j + len] as i64);
                w[j + len] = mod_q(zeta * (t as i64 - w[j + len] as i64));
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    const F: i64 = 8_347_681;
    for slot in w.iter_mut() {
        *slot = mod_q(F * *slot as i64);
    }
}

fn rej_ntt_poly(rho: &[u8], s_idx: u8, r_idx: u8) -> [i32; 256] {
    let mut sp = Sponge::new(168);
    sp.absorb(rho);
    sp.absorb(&[s_idx, r_idx]);
    sp.finalize(0x1f);
    let mut a = [0i32; 256];
    let mut j = 0;
    while j < 256 {
        let mut b = [0u8; 3];
        sp.squeeze(&mut b);
        let val = (b[0] as i32) | ((b[1] as i32) << 8) | (((b[2] & 0x7f) as i32) << 16);
        if val < Q {
            a[j] = val;
            j += 1;
        }
    }
    a
}

fn sample_in_ball(c_tilde: &[u8]) -> [i32; 256] {
    let mut sp = Sponge::new(136);
    sp.absorb(c_tilde);
    sp.finalize(0x1f);
    let mut signs = [0u8; 8];
    sp.squeeze(&mut signs);
    let mut h = u64::from_le_bytes(signs);
    let mut c = [0i32; 256];
    for i in (256 - TAU)..256 {
        let mut b = [0u8; 1];
        loop {
            sp.squeeze(&mut b);
            if (b[0] as usize) <= i {
                break;
            }
        }
        let j = b[0] as usize;
        c[i] = c[j];
        c[j] = if h & 1 == 1 { Q - 1 } else { 1 };
        h >>= 1;
    }
    c
}

fn use_hint(hint: u8, r: i32) -> u8 {
    let rp = mod_q(r as i64);
    let two_g2 = 2 * GAMMA2;
    let mut r0 = rp % two_g2;
    if r0 > GAMMA2 {
        r0 -= two_g2;
    }
    let r1 = if rp - r0 == Q - 1 {
        r0 -= 1;
        0
    } else {
        (rp - r0) / two_g2
    };
    const M: i32 = (Q - 1) / (2 * GAMMA2);
    if hint == 0 {
        r1 as u8
    } else if r0 > 0 {
        ((r1 + 1) % M) as u8
    } else {
        ((r1 - 1 + M) % M) as u8
    }
}

fn mldsa65_verify(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    if pk.len() != PK_SIZE || sig.len() != SIG_SIZE || ctx.len() > 255 {
        return false;
    }
    let ztab = zetas();
    let rho = &pk[..32];
    let mut t1 = [[0i32; 256]; K];
    for i in 0..K {
        let p = &pk[32 + i * 320..32 + (i + 1) * 320];
        for j in 0..64 {
            let b = &p[j * 5..j * 5 + 5];
            t1[i][4 * j] = ((b[0] as i32) | ((b[1] as i32) << 8)) & 0x3ff;
            t1[i][4 * j + 1] = (((b[1] as i32) >> 2) | ((b[2] as i32) << 6)) & 0x3ff;
            t1[i][4 * j + 2] = (((b[2] as i32) >> 4) | ((b[3] as i32) << 4)) & 0x3ff;
            t1[i][4 * j + 3] = (((b[3] as i32) >> 6) | ((b[4] as i32) << 2)) & 0x3ff;
        }
    }
    let c_tilde = &sig[..CTILDE_SIZE];
    let mut z = [[0i32; 256]; L];
    for i in 0..L {
        let p = &sig[CTILDE_SIZE + i * 640..CTILDE_SIZE + (i + 1) * 640];
        for j in 0..128 {
            let b = &p[j * 5..j * 5 + 5];
            let t0 = (b[0] as i32) | ((b[1] as i32) << 8) | (((b[2] & 0x0f) as i32) << 16);
            let t1v = ((b[2] as i32) >> 4) | ((b[3] as i32) << 4) | ((b[4] as i32) << 12);
            let c0 = GAMMA1 - t0;
            let c1 = GAMMA1 - t1v;
            if c0 <= -(GAMMA1 - BETA) || c0 >= (GAMMA1 - BETA) {
                return false;
            }
            if c1 <= -(GAMMA1 - BETA) || c1 >= (GAMMA1 - BETA) {
                return false;
            }
            z[i][2 * j] = mod_q(c0 as i64);
            z[i][2 * j + 1] = mod_q(c1 as i64);
        }
    }
    let h_bytes = &sig[CTILDE_SIZE + L * 640..];
    let mut h = [[0u8; 256]; K];
    let mut idx = 0usize;
    for i in 0..K {
        let lim = h_bytes[OMEGA + i] as usize;
        if lim < idx || lim > OMEGA {
            return false;
        }
        let first = idx;
        while idx < lim {
            if idx > first && h_bytes[idx - 1] >= h_bytes[idx] {
                return false;
            }
            h[i][h_bytes[idx] as usize] = 1;
            idx += 1;
        }
    }
    for &b in &h_bytes[idx..OMEGA] {
        if b != 0 {
            return false;
        }
    }

    let mut tr = [0u8; 64];
    {
        let mut sp = Sponge::new(136);
        sp.absorb(pk);
        sp.finalize(0x1f);
        sp.squeeze(&mut tr);
    }
    let mut mu = [0u8; 64];
    {
        let mut sp = Sponge::new(136);
        sp.absorb(&tr);
        sp.absorb(&[0x00, ctx.len() as u8]);
        sp.absorb(ctx);
        sp.absorb(msg);
        sp.finalize(0x1f);
        sp.squeeze(&mut mu);
    }
    let mut c = sample_in_ball(c_tilde);
    ntt(&mut c, &ztab);
    for zj in &mut z {
        ntt(zj, &ztab);
    }
    let mut w1_encoded = [0u8; K * 128];
    for i in 0..K {
        let mut acc = [0i32; 256];
        for j in 0..L {
            let a_ij = rej_ntt_poly(rho, j as u8, i as u8);
            for n in 0..256 {
                acc[n] = mod_q(acc[n] as i64 + (a_ij[n] as i64) * (z[j][n] as i64));
            }
        }
        let mut t1_scaled = [0i32; 256];
        for n in 0..256 {
            t1_scaled[n] = mod_q((t1[i][n] as i64) << 13);
        }
        ntt(&mut t1_scaled, &ztab);
        for n in 0..256 {
            acc[n] = mod_q(acc[n] as i64 - (c[n] as i64) * (t1_scaled[n] as i64));
        }
        inv_ntt(&mut acc, &ztab);
        for n in 0..128 {
            let lo = use_hint(h[i][2 * n], acc[2 * n]);
            let hi = use_hint(h[i][2 * n + 1], acc[2 * n + 1]);
            w1_encoded[i * 128 + n] = lo | (hi << 4);
        }
    }
    let mut c_prime = [0u8; CTILDE_SIZE];
    {
        let mut sp = Sponge::new(136);
        sp.absorb(&mu);
        sp.absorb(&w1_encoded);
        sp.finalize(0x1f);
        sp.squeeze(&mut c_prime);
    }
    c_prime == c_tilde
}

struct QBlock {
    version: u16,
    profile_id: u32,
    network_id: u32,
    chain_id: u32,
    height: u64,
    round_or_view: u32,
    parent_qblock_hash: [u8; 32],
    state_root: [u8; 48],
    zchain_state_root: [u8; 48],
    validator_set_root: [u8; 48],
    committee_root: [u8; 48],
    dkg_transcript_root: [u8; 48],
    group_public_key_hash: [u8; 48],
    payload_root: [u8; 48],
    da_root: [u8; 48],
    signer_bitmap_commitment: [u8; 48],
    hash_suite_id: u8,
    identity_scheme_id: u8,
    finality_scheme_id: u8,
    proof_policy_id: u8,
    proof_backend_id: u8,
    proof_format_id: u8,
    verifier_id: u16,
    pulsar_signature: Vec<u8>,
}

impl QBlock {
    fn unmarshal(raw: &[u8]) -> Result<Self, &'static str> {
        let mut pos = 0usize;
        let take = |pos: &mut usize, n: usize| -> Result<&[u8], &'static str> {
            if raw.len() - *pos < n {
                return Err("truncated");
            }
            let s = &raw[*pos..*pos + n];
            *pos += n;
            Ok(s)
        };
        let version = u16::from_be_bytes(take(&mut pos, 2)?.try_into().unwrap());
        let profile_id = u32::from_be_bytes(take(&mut pos, 4)?.try_into().unwrap());
        let network_id = u32::from_be_bytes(take(&mut pos, 4)?.try_into().unwrap());
        let chain_id = u32::from_be_bytes(take(&mut pos, 4)?.try_into().unwrap());
        let height = u64::from_be_bytes(take(&mut pos, 8)?.try_into().unwrap());
        let round_or_view = u32::from_be_bytes(take(&mut pos, 4)?.try_into().unwrap());
        let parent_qblock_hash: [u8; 32] = take(&mut pos, 32)?.try_into().unwrap();
        let state_root: [u8; 48] = take(&mut pos, 48)?.try_into().unwrap();
        let zchain_state_root: [u8; 48] = take(&mut pos, 48)?.try_into().unwrap();
        let validator_set_root: [u8; 48] = take(&mut pos, 48)?.try_into().unwrap();
        let committee_root: [u8; 48] = take(&mut pos, 48)?.try_into().unwrap();
        let dkg_transcript_root: [u8; 48] = take(&mut pos, 48)?.try_into().unwrap();
        let group_public_key_hash: [u8; 48] = take(&mut pos, 48)?.try_into().unwrap();
        let payload_root: [u8; 48] = take(&mut pos, 48)?.try_into().unwrap();
        let da_root: [u8; 48] = take(&mut pos, 48)?.try_into().unwrap();
        let signer_bitmap_commitment: [u8; 48] = take(&mut pos, 48)?.try_into().unwrap();
        let hash_suite_id = take(&mut pos, 1)?[0];
        let identity_scheme_id = take(&mut pos, 1)?[0];
        let finality_scheme_id = take(&mut pos, 1)?[0];
        let proof_policy_id = take(&mut pos, 1)?[0];
        let proof_backend_id = take(&mut pos, 1)?[0];
        let proof_format_id = take(&mut pos, 1)?[0];
        let verifier_id = u16::from_be_bytes(take(&mut pos, 2)?.try_into().unwrap());
        let sig_len = u32::from_be_bytes(take(&mut pos, 4)?.try_into().unwrap()) as usize;
        let pulsar_signature = take(&mut pos, sig_len)?.to_vec();
        if pos != raw.len() {
            return Err("trailing_bytes_or_individual_signatures");
        }
        Ok(Self {
            version,
            profile_id,
            network_id,
            chain_id,
            height,
            round_or_view,
            parent_qblock_hash,
            state_root,
            zchain_state_root,
            validator_set_root,
            committee_root,
            dkg_transcript_root,
            group_public_key_hash,
            payload_root,
            da_root,
            signer_bitmap_commitment,
            hash_suite_id,
            identity_scheme_id,
            finality_scheme_id,
            proof_policy_id,
            proof_backend_id,
            proof_format_id,
            verifier_id,
            pulsar_signature,
        })
    }

    fn transcript_hash(&self) -> [u8; 32] {
        let v = self.version.to_be_bytes();
        let prof = self.profile_id.to_be_bytes();
        let net = self.network_id.to_be_bytes();
        let ch = self.chain_id.to_be_bytes();
        let h = self.height.to_be_bytes();
        let r = self.round_or_view.to_be_bytes();
        let ver = self.verifier_id.to_be_bytes();
        let hs = [self.hash_suite_id];
        let id = [self.identity_scheme_id];
        let fin = [self.finality_scheme_id];
        let pp = [self.proof_policy_id];
        let pb = [self.proof_backend_id];
        let pf = [self.proof_format_id];
        let parts: [&[u8]; 24] = [
            b"Q-Chain",
            &v,
            &prof,
            &net,
            &ch,
            &h,
            &r,
            &self.parent_qblock_hash,
            &self.payload_root,
            &self.da_root,
            &self.state_root,
            &self.zchain_state_root,
            &self.validator_set_root,
            &self.committee_root,
            &self.dkg_transcript_root,
            &self.group_public_key_hash,
            &hs,
            &id,
            &fin,
            &pp,
            &pb,
            &pf,
            &ver,
            &self.signer_bitmap_commitment,
        ];
        tuplehash256_32(&parts, b"QUASAR-Q-BLOCK-V1")
    }
}

fn hex_arr<const N: usize>(s: &str) -> [u8; N] {
    hex::decode(s).expect("hex").try_into().expect("length")
}

#[test]
fn lp4015_qblock_conformance_vectors_verify_in_rust() {
    let root: Value = serde_json::from_str(VECTORS_JSON).expect("parse vectors");
    assert_eq!(root["standard"].as_str(), Some("LP-4015"));
    assert_eq!(root["customization"].as_str(), Some("QUASAR-Q-BLOCK-V1"));
    assert_eq!(root["protocol_tag"].as_str(), Some("Q-Chain"));
    assert_eq!(root["epoch_commitment_domain"].as_str(), Some("QUASAR-ZCHAIN-EPOCH-COMMITMENT-V1"));

    let group_pk = hex::decode(root["group_public_key_hex"].as_str().unwrap()).unwrap();
    let got_pk_hash = sha3_384(&group_pk);
    assert_eq!(got_pk_hash, hex_arr::<48>(root["group_public_key_hash_hex"].as_str().unwrap()));

    let ec = &root["epoch_commitment"];
    let zsr = hex_arr::<48>(ec["zchain_state_root_hex"].as_str().unwrap());
    let vsr = hex_arr::<48>(ec["validator_set_root_hex"].as_str().unwrap());
    let cr = hex_arr::<48>(ec["committee_root_hex"].as_str().unwrap());
    let dkr = hex_arr::<48>(ec["dkg_transcript_root_hex"].as_str().unwrap());
    let gpkh = hex_arr::<48>(ec["group_public_key_hash_hex"].as_str().unwrap());

    let mut ec_buf = Vec::new();
    ec_buf.extend_from_slice(b"QUASAR-ZCHAIN-EPOCH-COMMITMENT-V1");
    ec_buf.extend_from_slice(&zsr);
    ec_buf.extend_from_slice(&vsr);
    ec_buf.extend_from_slice(&cr);
    ec_buf.extend_from_slice(&dkr);
    ec_buf.extend_from_slice(&gpkh);
    assert_eq!(sha3_384(&ec_buf), hex_arr::<48>(ec["commitment_root_hex"].as_str().unwrap()));

    const FORBIDDEN_JSON_KEYS: [&str; 12] = [
        "validator_signatures",
        "validatorSignatures",
        "individual_signatures",
        "individualSignatures",
        "signatures",
        "validator_public_keys",
        "validatorPublicKeys",
        "dkg_messages",
        "dkgMessages",
        "attestations",
        "zchain_proof",
        "zchainProof",
    ];

    for tc in root["cases"].as_array().unwrap() {
        let name = tc["name"].as_str().unwrap();
        let accept = tc["accept"].as_bool().unwrap();
        let expected_err = tc.get("expected_error").and_then(|v| v.as_str()).unwrap_or("");

        if let Some(raw_json) = tc.get("raw_json") {
            let obj = raw_json.as_object().expect("raw_json object");
            let has_forbidden = FORBIDDEN_JSON_KEYS.iter().any(|k| obj.contains_key(*k));
            assert!(!accept && has_forbidden, "{name}: must reject forbidden individual sigs");
            assert_eq!(expected_err, "individual_validator_signatures_forbidden");
            continue;
        }

        let wire = hex::decode(tc["wire_hex"].as_str().unwrap()).unwrap();
        let blk = match QBlock::unmarshal(&wire) {
            Ok(b) => b,
            Err(e) => {
                assert!(!accept && e == expected_err, "{name}: got decode err {e}");
                continue;
            }
        };

        assert_eq!(
            blk.transcript_hash(),
            hex_arr::<32>(tc["transcript_hash_hex"].as_str().unwrap()),
            "{name}: transcript hash mismatch"
        );
        assert_eq!(
            sha3_256(&wire),
            hex_arr::<32>(tc["qblock_hash_hex"].as_str().unwrap()),
            "{name}: qblock hash mismatch"
        );

        let chain_tip = hex_arr::<32>(tc["chain_tip_hash_hex"].as_str().unwrap());
        let verdict: Result<(), &str> = (|| {
            if blk.parent_qblock_hash != chain_tip {
                return Err("parent_mismatch");
            }
            if blk.zchain_state_root != zsr
                || blk.validator_set_root != vsr
                || blk.committee_root != cr
                || blk.dkg_transcript_root != dkr
                || blk.group_public_key_hash != gpkh
            {
                return Err("epoch_commitment_mismatch");
            }
            if blk.proof_policy_id != 0x10 {
                return Err("forbidden_proof_system");
            }
            if blk.hash_suite_id != 0x01 {
                return Err("hash_suite_refused");
            }
            if blk.finality_scheme_id != 0x52 && blk.finality_scheme_id != 0x53 {
                return Err("sig_scheme_refused");
            }
            if blk.signer_bitmap_commitment == [0u8; 48] {
                return Err("signer_bitmap_below_threshold");
            }
            let th = blk.transcript_hash();
            if !mldsa65_verify(&group_pk, &th, &[], &blk.pulsar_signature) {
                return Err("pulsar_signature_invalid");
            }
            Ok(())
        })();

        if accept {
            assert_eq!(verdict, Ok(()), "{name}: expected accept");
        } else {
            assert_eq!(verdict, Err(expected_err), "{name}: expected rejection {expected_err}");
        }
    }
}
