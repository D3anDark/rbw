use zeroize::Zeroize as _;

// one 4 KiB page, less the u32 length that ArrayVec keeps in front
const LEN: usize = 4092;

static REGION_LOCK_WORKS: std::sync::OnceLock<bool> =
    std::sync::OnceLock::new();

// one page per secret, because on Linux one munlock unlocks the page for all.
// shortcut: ARM kernels with 64 KiB pages still share, raise 16384 for those
#[repr(align(4096))]
#[cfg_attr(target_arch = "aarch64", repr(align(16384)))]
struct Page(arrayvec::ArrayVec<u8, LEN>);

pub struct Vec {
    // dropped before data: musl unmaps freed memory, and unlocking it then fails
    _lock: Option<region::LockGuard>,
    data: Box<Page>,
}

impl Default for Vec {
    fn default() -> Self {
        let data = Box::new(Page(arrayvec::ArrayVec::new()));
        let lock = match REGION_LOCK_WORKS.get() {
            Some(true) => Some(
                region::lock(data.0.as_ptr(), data.0.capacity()).unwrap(),
            ),
            Some(false) => None,
            None => match region::lock(data.0.as_ptr(), data.0.capacity()) {
                Ok(lock) => {
                    let _ = REGION_LOCK_WORKS.set(true);
                    Some(lock)
                }
                Err(e) => {
                    if REGION_LOCK_WORKS.set(false).is_ok() {
                        eprintln!("failed to lock memory region: {e}");
                    }
                    None
                }
            },
        };
        Self { _lock: lock, data }
    }
}

impl Vec {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn data(&self) -> &[u8] {
        self.data.0.as_slice()
    }

    pub fn data_mut(&mut self) -> &mut [u8] {
        self.data.0.as_mut_slice()
    }

    pub fn zero(&mut self) {
        self.truncate(0);
        self.data.0.extend(std::iter::repeat_n(0, LEN));
    }

    pub fn extend(&mut self, it: impl Iterator<Item = u8>) {
        self.data.0.extend(it);
    }

    pub fn truncate(&mut self, len: usize) {
        self.data.0.truncate(len);
    }
}

impl Drop for Vec {
    fn drop(&mut self) {
        self.zero();
        self.data.0.zeroize();
    }
}

impl Clone for Vec {
    fn clone(&self) -> Self {
        let mut new_vec = Self::new();
        new_vec.extend(self.data().iter().copied());
        new_vec
    }
}

#[derive(Clone)]
pub struct Password {
    password: Vec,
}

impl Password {
    pub fn new(password: Vec) -> Self {
        Self { password }
    }

    pub fn password(&self) -> &[u8] {
        self.password.data()
    }
}

#[derive(Clone)]
pub struct Keys {
    keys: Vec,
}

impl Keys {
    pub fn new(keys: Vec) -> Self {
        Self { keys }
    }

    pub fn enc_key(&self) -> &[u8] {
        &self.keys.data()[0..32]
    }

    pub fn mac_key(&self) -> &[u8] {
        &self.keys.data()[32..64]
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.keys.data()[0..64]
    }
}

#[derive(Clone)]
pub struct PasswordHash {
    hash: Vec,
}

impl PasswordHash {
    pub fn new(hash: Vec) -> Self {
        Self { hash }
    }

    pub fn hash(&self) -> &[u8] {
        self.hash.data()
    }
}

#[derive(Clone)]
pub struct PrivateKey {
    private_key: Vec,
}

impl PrivateKey {
    pub fn new(private_key: Vec) -> Self {
        Self { private_key }
    }

    pub fn private_key(&self) -> &[u8] {
        self.private_key.data()
    }
}

#[derive(Clone)]
pub struct ApiKey {
    client_id: Password,
    client_secret: Password,
}

impl ApiKey {
    pub fn new(client_id: Password, client_secret: Password) -> Self {
        Self {
            client_id,
            client_secret,
        }
    }

    pub fn client_id(&self) -> &[u8] {
        self.client_id.password()
    }

    pub fn client_secret(&self) -> &[u8] {
        self.client_secret.password()
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_one_page_per_secret() {
        let mut secrets = [(); 8].map(|()| Vec::new());
        let mut pages = std::collections::HashSet::new();
        for secret in &mut secrets {
            secret.zero();
            let bytes = secret.data();
            let first = region::page::floor(&raw const bytes[0]);
            let last = region::page::floor(&raw const bytes[LEN - 1]);
            assert_eq!(first, last);
            assert!(pages.insert(first), "two secrets on one page");
        }
    }
}
