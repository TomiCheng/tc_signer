/// Bouncy Castle's `Adrs`: the 32-byte address of FIPS 205.
#[derive(Clone, Copy, Default)]
pub(crate) struct Adrs(pub(crate) [u8; 32]);

pub(crate) const WOTS_HASH: u32 = 0;
pub(crate) const WOTS_PK: u32 = 1;
pub(crate) const TREE: u32 = 2;
pub(crate) const FORS_TREE: u32 = 3;
pub(crate) const FORS_PK: u32 = 4;
pub(crate) const WOTS_PRF: u32 = 5;
pub(crate) const FORS_PRF: u32 = 6;

impl Adrs {
    /// Writes a big-endian word at `offset`. Constant time.
    fn put(&mut self, offset: usize, value: u32) {
        self.0[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
    }

    /// Sets the layer address. Constant time.
    pub(crate) fn set_layer(&mut self, layer: u32) {
        self.put(0, layer);
    }

    /// Sets the tree address. Constant time.
    pub(crate) fn set_tree(&mut self, tree: u64) {
        self.0[8..16].copy_from_slice(&tree.to_be_bytes());
    }

    /// Sets the type and clears the 12 bytes after it, setTypeAndClear of FIPS 205.
    /// Constant time.
    pub(crate) fn set_type_and_clear(&mut self, kind: u32) {
        self.put(16, kind);
        self.0[20..].fill(0);
    }

    /// Sets the type alone, Bouncy Castle's `SetType`. Constant time.
    pub(crate) fn set_type(&mut self, kind: u32) {
        self.put(16, kind);
    }

    /// Sets the key pair address. Constant time.
    pub(crate) fn set_key_pair(&mut self, index: u32) {
        self.put(20, index);
    }

    /// The key pair address. Constant time.
    pub(crate) fn key_pair(&self) -> u32 {
        u32::from_be_bytes(self.0[20..24].try_into().expect("4 bytes"))
    }

    /// Sets the chain address. Constant time.
    pub(crate) fn set_chain(&mut self, index: u32) {
        self.put(24, index);
    }

    /// Sets the hash address. Constant time.
    pub(crate) fn set_hash(&mut self, index: u32) {
        self.put(28, index);
    }

    /// Sets the tree height. Constant time.
    pub(crate) fn set_tree_height(&mut self, height: u32) {
        self.put(24, height);
    }

    /// Sets the tree index. Constant time.
    pub(crate) fn set_tree_index(&mut self, index: u32) {
        self.put(28, index);
    }

    /// The tree index. Constant time.
    pub(crate) fn tree_index(&self) -> u32 {
        u32::from_be_bytes(self.0[28..32].try_into().expect("4 bytes"))
    }

    /// The 22-byte compressed address of the SHA2 parameter sets. Constant time.
    pub(crate) fn compressed(&self) -> [u8; 22] {
        let mut out = [0u8; 22];
        out[0] = self.0[3];
        out[1..9].copy_from_slice(&self.0[8..16]);
        out[9] = self.0[19];
        out[10..].copy_from_slice(&self.0[20..]);
        out
    }
}
