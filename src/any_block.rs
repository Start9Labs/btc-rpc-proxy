//! SHA256d and BLAKE2b blocks share the transaction encoding, not the header.

use anyhow::{ensure, Context, Result};
use bitcoin::blockdata::block::{Block, BlockHeader};
use bitcoin::consensus::deserialize;
use bitcoin::hashes::Hash;
use bitcoin::util::hash::bitcoin_merkle_root;
use bitcoin::{BlockHash, Transaction, TxMerkleNode, WitnessCommitment, WitnessMerkleNode, Wtxid};

use crate::header_v2::{header_size, HeaderV2, HEADER_V1_SIZE, HEADER_V2_SIZE};

/// The commitment output's `OP_RETURN` prefix, from BIP141.
const COMMITMENT_MAGIC: [u8; 6] = [0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];

#[derive(Clone, Copy)]
pub(crate) enum SegwitStatus {
    Active,
    Inactive,
    LegacyUnknown,
}

#[derive(Debug, Clone)]
pub enum AnyHeader {
    V1(BlockHeader),
    V2(HeaderV2),
}

impl AnyHeader {
    pub fn block_hash(&self) -> BlockHash {
        match self {
            AnyHeader::V1(h) => h.block_hash(),
            AnyHeader::V2(h) => h.block_hash(),
        }
    }

    pub fn merkle_root(&self) -> TxMerkleNode {
        match self {
            AnyHeader::V1(h) => h.merkle_root,
            AnyHeader::V2(h) => h.merkle_root,
        }
    }

    pub fn is_v2(&self) -> bool {
        matches!(self, AnyHeader::V2(_))
    }
}

/// A parsed block, keeping the bytes it came from.
///
/// The raw serialization is retained because that is what the proxy actually
/// serves: callers want the block back verbatim, and re-serializing a parsed
/// block risks handing back something subtly different from what was verified.
#[derive(Debug, Clone)]
pub struct AnyBlock {
    pub header: AnyHeader,
    pub txdata: Vec<Transaction>,
    raw: Vec<u8>,
}

impl AnyBlock {
    /// Uses the requested hash to distinguish v2 from legacy signed versions.
    pub fn parse(bytes: &[u8], requested_hash: BlockHash) -> Result<Self> {
        let legacy: BlockHeader = deserialize(
            bytes
                .get(..HEADER_V1_SIZE)
                .context("truncated block header")?,
        )?;
        // Legacy blocks predating the version floor can set bit 31.
        let (header, hsize) =
            if header_size(bytes)? == HEADER_V2_SIZE && legacy.block_hash() != requested_hash {
                let extension = bytes
                    .get(..HEADER_V2_SIZE)
                    .context("truncated v2 block header")?;
                (AnyHeader::V2(HeaderV2::parse(extension)?), HEADER_V2_SIZE)
            } else {
                (AnyHeader::V1(legacy), HEADER_V1_SIZE)
            };
        let txdata: Vec<Transaction> = deserialize(&bytes[hsize..])?;
        if let AnyHeader::V2(h) = &header {
            ensure!(
                usize::from(h.txcount) == txdata.len(),
                "header commits to {} transactions, block carries {}",
                h.txcount,
                txdata.len()
            );
        }

        Ok(AnyBlock {
            header,
            txdata,
            raw: bytes.to_vec(),
        })
    }

    pub fn block_hash(&self) -> BlockHash {
        self.header.block_hash()
    }

    pub fn is_v2(&self) -> bool {
        self.header.is_v2()
    }

    /// The bytes this was parsed from, which is what gets served.
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    /// Serialized size, which is simply the bytes it arrived as.
    ///
    /// `Block::size()` recomputes this by re-encoding; here the bytes are
    /// already held, so this is the size of what will actually be served rather
    /// than the size of something equal to it.
    pub fn size(&self) -> usize {
        self.raw.len()
    }

    /// Size of everything that is not a transaction: the header and the count.
    ///
    /// `Block::base_size()` hardcodes 80 for the header. This is the one place
    /// that difference matters for weight, which is why weight is reimplemented
    /// rather than borrowed.
    fn base_size(&self) -> usize {
        let header_len = match &self.header {
            AnyHeader::V1(_) => HEADER_V1_SIZE,
            AnyHeader::V2(_) => HEADER_V2_SIZE,
        };
        header_len + bitcoin::VarInt(self.txdata.len() as u64).len()
    }

    /// Block weight, as BIP141 defines it.
    ///
    /// Mirrors `Block::weight()`. A v2 header is 84 bytes longer, and since the
    /// header is base data it counts four times, so a v2 block's weight exceeds
    /// a v1 block's by 336 for the header alone.
    pub fn weight(&self) -> usize {
        const WITNESS_SCALE_FACTOR: usize = 4;
        let base_weight = WITNESS_SCALE_FACTOR * self.base_size();
        let txs_weight: usize = self.txdata.iter().map(|tx| tx.weight()).sum();
        base_weight + txs_weight
    }

    /// Serialized size with witness data removed.
    ///
    /// Mirrors `Block::strippedsize()`, with the header length taken from the
    /// header rather than assumed to be 80.
    pub fn strippedsize(&self) -> usize {
        let txs: usize = self.txdata.iter().map(|tx| tx.strippedsize()).sum();
        self.base_size() + txs
    }

    pub fn compute_merkle_root(&self) -> Option<TxMerkleNode> {
        let hashes = self.txdata.iter().map(|tx| tx.txid().as_hash());
        bitcoin_merkle_root(hashes).map(|h| h.into())
    }

    pub fn check_merkle_root(&self) -> bool {
        match self.compute_merkle_root() {
            Some(root) => root == self.header.merkle_root(),
            None => false,
        }
    }

    /// A merkle root does not tell a block from one with its trailing transactions repeated (CVE-2012-2459).
    pub fn has_unique_txids(&self) -> bool {
        let mut seen = std::collections::HashSet::with_capacity(self.txdata.len());
        self.txdata.iter().all(|tx| seen.insert(tx.txid()))
    }

    /// Checks witness commitments under the rules active for this block.
    pub(crate) fn check_witnesses(&self, segwit: SegwitStatus) -> bool {
        let has_witnesses = || {
            self.txdata
                .iter()
                .any(|tx| tx.input.iter().any(|input| !input.witness.is_empty()))
        };
        if matches!(segwit, SegwitStatus::Inactive) {
            return !has_witnesses();
        }
        let Some((coinbase, rest)) = self.txdata.split_first() else {
            return false;
        };
        if !coinbase.is_coin_base() {
            return false;
        }
        let commitment = coinbase.output.iter().rev().find_map(|output| {
            let digest = output
                .script_pubkey
                .as_bytes()
                .strip_prefix(&COMMITMENT_MAGIC)?;
            WitnessCommitment::from_slice(digest.get(..32)?).ok()
        });
        let Some(commitment) = commitment else {
            return !has_witnesses();
        };
        let mut reserved = coinbase.input[0].witness.iter();
        let reserved: &[u8] = match (reserved.next(), reserved.next()) {
            (Some(value), None) if value.len() == 32 => value,
            // Legacy signalling-era commitments can reproduce without a reserved value.
            (None, _) if matches!(segwit, SegwitStatus::LegacyUnknown) && !has_witnesses() => {
                &[0; 32]
            }
            _ => return false,
        };
        let hashes = std::iter::once(Wtxid::all_zeros().as_hash())
            .chain(rest.iter().map(|tx| tx.wtxid().as_hash()));
        let root =
            WitnessMerkleNode::from(bitcoin_merkle_root(hashes).expect("coinbase yields a root"));
        commitment == Block::compute_witness_commitment(&root, reserved)
    }
}

impl From<Block> for AnyBlock {
    fn from(b: Block) -> Self {
        let raw = bitcoin::consensus::serialize(&b);
        AnyBlock {
            header: AnyHeader::V1(b.header),
            txdata: b.txdata,
            raw,
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::Value;

    fn regtest_doc() -> Value {
        serde_json::from_str(include_str!("tests/blake2b_regtest.json")).expect("valid json")
    }

    pub(crate) fn block_at(height: &str) -> (Vec<u8>, BlockHash, usize) {
        let doc = regtest_doc();
        let e = &doc["blocks"][height];
        (
            hex::decode(e["raw"].as_str().expect("raw")).expect("hex"),
            serde_json::from_value(e["hash"].clone()).expect("hash"),
            e["ntx"].as_u64().expect("ntx") as usize,
        )
    }

    #[test]
    fn a_v2_block_parses_and_hashes_to_what_the_chain_says() {
        for height in ["19", "20", "131"] {
            let (raw, hash, ntx) = block_at(height);
            let b = AnyBlock::parse(&raw, hash).expect("parses");
            assert_eq!(b.block_hash(), hash, "height {}", height);
            assert_eq!(b.txdata.len(), ntx, "height {} tx count", height);
            assert_eq!(b.raw(), &raw[..], "height {} raw bytes preserved", height);
        }
    }

    #[test]
    fn rust_bitcoin_cannot_do_the_same() {
        let (raw, hash, ntx) = block_at("131");
        match bitcoin::consensus::deserialize::<Block>(&raw) {
            Err(_) => {}
            Ok(b) => {
                assert_ne!(b.block_hash(), hash, "it got the hash right");
                assert_ne!(b.txdata.len(), ntx, "it got the transaction count right");
            }
        }
    }

    #[test]
    fn a_v2_block_commits_to_its_own_transaction_count() {
        let (mut raw, hash, count) = block_at("131");
        raw[108..110].copy_from_slice(&((count + 1) as u16).to_le_bytes());
        assert!(AnyBlock::parse(&raw, hash).is_err());
    }

    #[test]
    fn merkle_and_witness_checks_hold_on_a_real_v2_block() {
        for height in ["19", "20", "131"] {
            let (raw, hash, _) = block_at(height);
            let b = AnyBlock::parse(&raw, hash).expect("parses");
            assert!(b.check_merkle_root(), "height {} merkle", height);
            assert!(
                b.check_witnesses(SegwitStatus::Active),
                "height {} witnesses",
                height
            );
        }
    }

    #[test]
    fn a_v2_commitment_requires_the_reserved_value_only_after_activation() {
        let (raw, hash, _) = block_at("20");
        let mut b = AnyBlock::parse(&raw, hash).expect("parses");
        assert!(b.check_witnesses(SegwitStatus::Active));
        assert!(!b.check_witnesses(SegwitStatus::Inactive));
        b.txdata[0].input[0].witness.clear();
        assert!(b.check_witnesses(SegwitStatus::Inactive));
        assert!(!b.check_witnesses(SegwitStatus::Active));
    }

    #[test]
    fn a_tampered_merkle_root_is_caught() {
        let (mut raw, hash, _) = block_at("131");
        raw[36] ^= 1;
        let b = AnyBlock::parse(&raw, hash).expect("still parses");
        assert!(!b.check_merkle_root(), "a flipped merkle root should fail");
    }

    #[test]
    fn trailing_bytes_are_refused() {
        let (mut raw, hash, _) = block_at("19");
        raw.push(0);
        assert!(AnyBlock::parse(&raw, hash).is_err(), "trailing byte");
    }

    #[test]
    fn v1_decodes_even_with_a_negative_version() {
        let mut block: Block = deserialize(&hex::decode(V1_BLOCK).expect("hex")).expect("v1 block");
        for version in [block.header.version, i32::MIN] {
            block.header.version = version;
            let raw = bitcoin::consensus::serialize(&block);
            let parsed = AnyBlock::parse(&raw, block.block_hash()).expect("v1 parses");
            assert!(!parsed.is_v2());
            assert_eq!(parsed.txdata, block.txdata);
            assert!(parsed.check_merkle_root());
        }
    }

    /// Mainnet block 100000, the canonical small v1 block with four
    /// transactions and no witnesses.
    const V1_BLOCK: &str = "0100000050120119172a610421a6c3011dd330d9df07b63616c2cc1f1cd00200000000006657a9252aacd5c0b2940996ecff952228c3067cc38d4885efb5a4ac4247e9f337221b4d4c86041b0f2b57100401000000010000000000000000000000000000000000000000000000000000000000000000ffffffff08044c86041b020602ffffffff0100f2052a010000004341041b0e8c2567c12536aa13357b79a073dc4444acb83c4ec7a0e2f99dd7457516c5817242da796924ca4e99947d087fedf9ce467cb9f7c6287078f801df276fdf84ac000000000100000001032e38e9c0a84c6046d687d10556dcacc41d275ec55fc00779ac88fdf357a187000000008c493046022100c352d3dd993a981beba4a63ad15c209275ca9470abfcd57da93b58e4eb5dce82022100840792bc1f456062819f15d33ee7055cf7b5ee1af1ebcc6028d9cdb1c3af7748014104f46db5e9d61a9dc27b8d64ad23e7383a4e6ca164593c2527c038c0857eb67ee8e825dca65046b82c9331586c82e0fd1f633f25f87c161bc6f8a630121df2b3d3ffffffff0200e32321000000001976a914c398efa9c392ba6013c5e04ee729755ef7f58b3288ac000fe208010000001976a914948c765a6914d43f2a7ac177da2c2f6b52de3d7c88ac000000000100000001c33ebff2a709f13d9f9a7569ab16a32786af7d7e2de09265e41c61d078294ecf010000008a4730440220032d30df5ee6f57fa46cddb5eb8d0d9fe8de6b342d27942ae90a3231e0ba333e02203deee8060fdc70230a7f5b4ad7d7bc3e628cbe219a886b84269eaeb81e26b4fe014104ae31c31bf91278d99b8377a35bbce5b27d9fff15456839e919453fc7b3f721f0ba403ff96c9deeb680e5fd341c0fc3a7b90da4631ee39560639db462e9cb850fffffffff0240420f00000000001976a914b0dcbf97eabf4404e31d952477ce822dadbe7e1088acc060d211000000001976a9146b1281eec25ab4e1e0793ff4e08ab1abb3409cd988ac0000000001000000010b6072b386d4a773235237f64c1126ac3b240c84b917a3909ba1c43ded5f51f4000000008c493046022100bb1ad26df930a51cce110cf44f7a48c3c561fd977500b1ae5d6b6fd13d0b3f4a022100c5b42951acedff14abba2736fd574bdb465f3e6f8da12e2c5303954aca7f78f3014104a7135bfe824c97ecc01ec7d7e336185c81e2aa2c41ab175407c09484ce9694b44953fcb751206564a9c24dd094d42fdbfdd5aad3e063ce6af4cfaaea4ea14fbbffffffff0140420f00000000001976a91439aa3d569e06a1d7926dc4be1193c99bf2eb9ee088ac00000000";
}
