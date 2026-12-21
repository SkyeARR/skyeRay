//! PKCS#11 session for the desk HSM.
//!
//! The private key stays on the token. This crate keeps a logged-in session
//! pool, asks the token for `CKM_ECDSA` on a pre-hashed digest, and normalizes
//! the signature in middleware. It does not export a private key. A missing
//! module, token, PIN, or two-approver grant fails closed.

#![allow(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

mod gate;
mod secp;

pub use gate::AuditRow;

use std::ffi::{CString, c_void};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use port_signer::{KeyPhase, KeyRecord, PortSigner, SignerError};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

/// Vault reference accepted by the desk.
pub const HSM_SIGNER_REF: &str = "hsm://desk/signer";

const CKF_SERIAL_SESSION: u64 = 0x0000_0004;
const CKF_RW_SESSION: u64 = 0x0000_0002;
const CKF_TOKEN_INITIALIZED: u64 = 0x0000_0400;
const CKU_USER: u64 = 1;
const CKO_PUBLIC_KEY: u64 = 2;
const CKO_PRIVATE_KEY: u64 = 3;
const CKK_EC: u64 = 0x0000_0003;
const CKK_EC_EDWARDS: u64 = 0x0000_0040;
const CKA_CLASS: u64 = 0;
const CKA_TOKEN: u64 = 0x0000_0001;
const CKA_PRIVATE: u64 = 0x0000_0002;
const CKA_LABEL: u64 = 0x0000_0003;
const CKA_KEY_TYPE: u64 = 0x0000_0100;
const CKA_ID: u64 = 0x0000_0102;
const CKA_SENSITIVE: u64 = 0x0000_0103;
const CKA_SIGN: u64 = 0x0000_0108;
const CKA_VERIFY: u64 = 0x0000_010A;
const CKA_EXTRACTABLE: u64 = 0x0000_0162;
const CKA_EC_PARAMS: u64 = 0x0000_0180;
const CKA_EC_POINT: u64 = 0x0000_0181;
const CKA_VALUE: u64 = 0x0000_0011;
const CKM_EC_KEY_PAIR_GEN: u64 = 0x0000_1040;
const CKM_EC_EDWARDS_KEY_PAIR_GEN: u64 = 0x0000_1055;
const CKM_EDDSA: u64 = 0x0000_1057;
const CKR_OK: u64 = 0;
const CKR_CANT_LOCK: u64 = 0x0000_000A;
const CKR_MECHANISM_INVALID: u64 = 0x0000_0070;
const CKR_FUNCTION_NOT_SUPPORTED: u64 = 0x0000_0054;
const CKR_TEMPLATE_INCONSISTENT: u64 = 0x0000_00D1;
const CKR_MECHANISM_PARAM_INVALID: u64 = 0x0000_0071;
const CKR_USER_ALREADY_LOGGED_IN: u64 = 0x0000_0100;
const CKF_OS_LOCKING_OK: u64 = 0x0000_0002;
const CKA_DERIVE: u64 = 0x0000_010C;

const ED25519_ID: &[u8] = b"skye-ed25519";
const SECP256K1_ID: &[u8] = b"skye-secp256k1";
const ED25519_LABEL: &[u8] = b"skye-desk-ed25519";
const SECP256K1_LABEL: &[u8] = b"skye-desk-secp256k1";
const ED25519_PARAMS: &[u8] = &[0x06, 0x03, 0x2B, 0x65, 0x70];
const SECP256K1_PARAMS: &[u8] = &[0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x0A];

type CkRv = u64;
type CkUlong = u64;
type CkSession = u64;
type CkObject = u64;
type CkSlot = u64;

#[repr(C)]
struct CkCInitializeArgs {
    create_mutex: *mut c_void,
    destroy_mutex: *mut c_void,
    lock_mutex: *mut c_void,
    unlock_mutex: *mut c_void,
    flags: CkUlong,
    reserved: *mut c_void,
}

#[repr(C)]
struct CkMechanism {
    mechanism: CkUlong,
    parameter: *mut c_void,
    parameter_len: CkUlong,
}

#[repr(C)]
struct CkAttribute {
    kind: CkUlong,
    value: *mut c_void,
    value_len: CkUlong,
}

#[repr(C)]
struct CkVersion {
    major: u8,
    minor: u8,
}

#[repr(C)]
struct CkTokenInfo {
    label: [u8; 32],
    manufacturer_id: [u8; 32],
    model: [u8; 16],
    serial_number: [u8; 16],
    flags: CkUlong,
    max_session_count: CkUlong,
    session_count: CkUlong,
    max_rw_session_count: CkUlong,
    rw_session_count: CkUlong,
    max_pin_len: CkUlong,
    min_pin_len: CkUlong,
    total_public_memory: CkUlong,
    free_public_memory: CkUlong,
    total_private_memory: CkUlong,
    free_private_memory: CkUlong,
    hardware_version: CkVersion,
    firmware_version: CkVersion,
    utc_time: [u8; 16],
}

type FnInitialize = unsafe extern "C" fn(*mut c_void) -> CkRv;
type FnFinalize = unsafe extern "C" fn(*mut c_void) -> CkRv;
type FnGetSlotList = unsafe extern "C" fn(u8, *mut CkSlot, *mut CkUlong) -> CkRv;
type FnGetTokenInfo = unsafe extern "C" fn(CkSlot, *mut CkTokenInfo) -> CkRv;
type FnOpenSession =
    unsafe extern "C" fn(CkSlot, u64, *mut c_void, *mut c_void, *mut CkSession) -> CkRv;
type FnCloseSession = unsafe extern "C" fn(CkSession) -> CkRv;
type FnLogin = unsafe extern "C" fn(CkSession, u64, *const u8, CkUlong) -> CkRv;
type FnLogout = unsafe extern "C" fn(CkSession) -> CkRv;
type FnFindObjectsInit = unsafe extern "C" fn(CkSession, *mut CkAttribute, CkUlong) -> CkRv;
type FnFindObjects = unsafe extern "C" fn(CkSession, *mut CkObject, CkUlong, *mut CkUlong) -> CkRv;
type FnFindObjectsFinal = unsafe extern "C" fn(CkSession) -> CkRv;
type FnSignInit = unsafe extern "C" fn(CkSession, *mut CkMechanism, CkObject) -> CkRv;
type FnSign = unsafe extern "C" fn(CkSession, *const u8, CkUlong, *mut u8, *mut CkUlong) -> CkRv;
type FnGetAttributeValue =
    unsafe extern "C" fn(CkSession, CkObject, *mut CkAttribute, CkUlong) -> CkRv;
type FnGenerateKeyPair = unsafe extern "C" fn(
    CkSession,
    *mut CkMechanism,
    *mut CkAttribute,
    CkUlong,
    *mut CkAttribute,
    CkUlong,
    *mut CkObject,
    *mut CkObject,
) -> CkRv;

struct Pkcs11 {
    _lib: *mut c_void,
    initialize: FnInitialize,
    finalize: FnFinalize,
    get_slot_list: FnGetSlotList,
    get_token_info: FnGetTokenInfo,
    open_session: FnOpenSession,
    close_session: FnCloseSession,
    login: FnLogin,
    logout: FnLogout,
    find_objects_init: FnFindObjectsInit,
    find_objects: FnFindObjects,
    find_objects_final: FnFindObjectsFinal,
    sign_init: FnSignInit,
    sign: FnSign,
    get_attribute_value: FnGetAttributeValue,
    generate_key_pair: FnGenerateKeyPair,
}

/// Open token session. Drop closes the session and finalizes the module.
pub struct HsmSigner {
    api: Pkcs11,
    session: Mutex<CkSession>,
    extra: Vec<Mutex<CkSession>>,
    cursor: AtomicUsize,
    key: CkObject,
    ec_key: Mutex<Option<CkObject>>,
    key_id: String,
    public_key: Vec<u8>,
    secp_public: Mutex<Vec<u8>>,
    ed_label: String,
    secp_label: Mutex<String>,
    phase: Mutex<KeyPhase>,
    gate: Mutex<gate::Gate>,
    failover: Vec<HsmSigner>,
}

// `C_Initialize` is called with `CKF_OS_LOCKING_OK`, so the module may be used
// from more than one thread. Each session still has its own mutex: PKCS#11
// forbids two calls on the same session at once. The library pointer stays in
// this process.
unsafe impl Send for HsmSigner {}
unsafe impl Sync for HsmSigner {}

impl HsmSigner {
    /// Open `hsm://desk/signer` from the operator module and PIN.
    ///
    /// `SKYE_PKCS11_MODULE` is the module path. `SKYE_PKCS11_MODULES` is an
    /// optional comma-separated replica list. A replica that does not open is
    /// skipped. The call fails only when every path fails. `SKYE_PKCS11_PIN`
    /// is the user PIN. Neither value is written to an error string.
    pub fn open_from_env() -> Result<Self, SignerError> {
        let module = std::env::var("SKYE_PKCS11_MODULE")
            .map_err(|_| SignerError::Refused("hsm://desk/signer token is not open"))?;
        let mut pin = std::env::var("SKYE_PKCS11_PIN")
            .map_err(|_| SignerError::Refused("hsm://desk/signer token is not open"))?;
        let paths = module_paths(&module);
        let result = open_replicas(&paths, pin.as_bytes());
        pin.zeroize();
        result
    }

    /// Open one module path and log in. A missing file is a closed token.
    pub fn open(module: &Path, pin: &[u8]) -> Result<Self, SignerError> {
        let secp_label = required_label("SKYE_PKCS11_SECP_LABEL", SECP256K1_LABEL)?;
        let ed_label = required_label("SKYE_PKCS11_ED25519_LABEL", ED25519_LABEL)?;
        let (api, slot, session) = open_logged_in(module, pin)?;
        let keys = match find_signing_keys(&api, session, &secp_label, &ed_label) {
            Ok(keys) => keys,
            Err(err) => {
                close_session(&api, session);
                return Err(err);
            }
        };
        let key = keys
            .ed
            .or(keys.ec)
            .ok_or(SignerError::Refused("hsm signing key is not on the token"));
        let key = match key {
            Ok(key) => key,
            Err(err) => {
                close_session(&api, session);
                return Err(err);
            }
        };
        let public_key = match read_public_key(&api, session, key) {
            Ok(raw) => match publish_public(keys.ed.is_some(), &raw) {
                Ok(public_key) => public_key,
                Err(err) => {
                    close_session(&api, session);
                    return Err(err);
                }
            },
            Err(err) => {
                close_session(&api, session);
                return Err(err);
            }
        };
        let secp_public = match keys.ec {
            Some(ec_key) => match read_public_key(&api, session, ec_key) {
                Ok(raw) => match secp::uncompressed(&raw) {
                    Ok(point) => point,
                    Err(_) => {
                        close_session(&api, session);
                        return Err(SignerError::Refused("hsm secp256k1 public key rejected"));
                    }
                },
                Err(err) => {
                    close_session(&api, session);
                    return Err(err);
                }
            },
            None => Vec::new(),
        };
        let extra = match open_extra(&api, slot, pool_size().saturating_sub(1), pin) {
            Ok(extra) => extra,
            Err(err) => {
                close_session(&api, session);
                return Err(err);
            }
        };
        let key_id = key_id_of(&public_key);
        Ok(Self {
            api,
            session: Mutex::new(session),
            extra,
            cursor: AtomicUsize::new(0),
            key,
            ec_key: Mutex::new(keys.ec),
            key_id,
            public_key,
            secp_public: Mutex::new(secp_public),
            ed_label,
            secp_label: Mutex::new(secp_label),
            phase: Mutex::new(KeyPhase::Active),
            gate: Mutex::new(gate::Gate::new()),
            failover: Vec::new(),
        })
    }

    /// Create non-extractable Ed25519 and secp256k1 keys when the token has none.
    ///
    /// The private keys are generated on the token. This call does not export
    /// them, and it does not write the PIN into an error string.
    pub fn ensure_signing_keys(module: &Path, pin: &[u8]) -> Result<(), SignerError> {
        let (api, _slot, session) = open_logged_in(module, pin)?;
        let result = generate_missing_keys(&api, session);
        close_session(&api, session);
        result
    }
}

impl PortSigner for HsmSigner {
    fn key_id(&self) -> Result<String, SignerError> {
        Ok(self.key_id.clone())
    }

    fn phase(&self) -> Result<KeyPhase, SignerError> {
        self.phase
            .lock()
            .map(|phase| *phase)
            .map_err(|_| SignerError::Locked)
    }

    fn public_key(&self) -> Result<Vec<u8>, SignerError> {
        Ok(self.public_key.clone())
    }

    fn sign(&self, domain: &[u8], message: &[u8]) -> Result<Vec<u8>, SignerError> {
        if domain.is_empty() || message.is_empty() {
            return Err(SignerError::Refused("empty domain or message"));
        }
        let phase = self.phase.lock().map_err(|_| SignerError::Locked)?;
        if *phase != KeyPhase::Active {
            return Err(SignerError::Refused("key is not active"));
        }
        self.admit()?;
        let mut signed = Vec::with_capacity(domain.len() + message.len() + 1);
        signed.extend_from_slice(domain);
        signed.push(0);
        signed.extend_from_slice(message);
        let (replica, signature) = self.sign_any(false, CKM_EDDSA, &signed)?;
        self.record(false, replica, &signed, &signature)?;
        Ok(signature)
    }

    fn sign_chain(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        if payload.is_empty() || payload.len() > 64 * 1024 {
            return Err(SignerError::Refused("empty domain or message"));
        }
        let phase = self.phase.lock().map_err(|_| SignerError::Locked)?;
        if *phase != KeyPhase::Active {
            return Err(SignerError::Refused("key is not active"));
        }
        self.admit()?;
        let ec = payload.len() == 32;
        if ec
            && self
                .ec_key
                .lock()
                .map_err(|_| SignerError::Locked)?
                .is_none()
        {
            return Err(SignerError::Refused(
                "hsm secp256k1 key is not on the token",
            ));
        }
        let mechanism = if ec { secp::CKM_ECDSA } else { CKM_EDDSA };
        let (replica, signature) = self.sign_any(ec, mechanism, payload)?;
        self.record(ec, replica, payload, &signature)?;
        Ok(signature)
    }

    fn rotate(&self, _passphrase: &str) -> Result<KeyRecord, SignerError> {
        Err(SignerError::Refused("hsm keys rotate on the token"))
    }

    fn destroy(&self) -> Result<(), SignerError> {
        let mut phase = self.phase.lock().map_err(|_| SignerError::Locked)?;
        *phase = KeyPhase::Destroyed;
        Ok(())
    }
}

impl HsmSigner {
    /// Record one approver fingerprint. Chain signing needs two distinct unexpired grants.
    pub fn present_grant(
        &self,
        name: &str,
        fingerprint: &[u8],
        expires_unix: u64,
    ) -> Result<(), SignerError> {
        self.gate
            .lock()
            .map_err(|_| SignerError::Locked)?
            .present(name, fingerprint, expires_unix)
    }

    /// Audit rows for accepted signatures. No PIN and no private key.
    pub fn audit(&self) -> Result<Vec<AuditRow>, SignerError> {
        Ok(self
            .gate
            .lock()
            .map_err(|_| SignerError::Locked)?
            .rows()
            .to_vec())
    }

    /// Public key that matches `payload`.
    ///
    /// A 32-byte digest is Ethereum or Bitcoin, so this returns the compressed
    /// secp256k1 point. Any other payload is Solana and returns the Ed25519 point.
    pub fn chain_public_key(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        if payload.len() == 32 {
            let point = self.secp_public.lock().map_err(|_| SignerError::Locked)?;
            secp::compress_point(&point)
                .map_err(|_| SignerError::Refused("hsm secp256k1 public key rejected"))
        } else {
            Ok(self.public_key.clone())
        }
    }

    /// Generate a new non-extractable secp256k1 key under `next` and use it.
    ///
    /// The previous private key stays on the token. This does not export either key.
    /// A FIPS partition that has not enabled secp256k1 fails here. After a restart,
    /// set `SKYE_PKCS11_SECP_LABEL` to `next` or the process selects the previous label.
    pub fn rotate_label(&self, next: &str) -> Result<KeyRecord, SignerError> {
        if !label_ok(next) {
            return Err(SignerError::Refused("hsm label rejected"));
        }
        let phase = self.phase.lock().map_err(|_| SignerError::Locked)?;
        if *phase != KeyPhase::Active {
            return Err(SignerError::Refused("key is not active"));
        }
        let session = self.session.lock().map_err(|_| SignerError::Locked)?;
        let handle = generate_pair(
            &self.api,
            *session,
            CKM_EC_KEY_PAIR_GEN,
            CKK_EC,
            SECP256K1_PARAMS,
            next.as_bytes(),
            next.as_bytes(),
        )?;
        let raw = read_public_key(&self.api, *session, handle)?;
        let public_key = secp::uncompressed(&raw)
            .map_err(|_| SignerError::Refused("hsm secp256k1 public key rejected"))?;
        *self.ec_key.lock().map_err(|_| SignerError::Locked)? = Some(handle);
        *self.secp_public.lock().map_err(|_| SignerError::Locked)? = public_key.clone();
        *self.secp_label.lock().map_err(|_| SignerError::Locked)? = next.to_owned();
        Ok(KeyRecord {
            key_id: key_id_of(&public_key),
            phase: KeyPhase::Active,
            public_key,
        })
    }

    fn admit(&self) -> Result<(), SignerError> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs())
            .unwrap_or(0);
        self.gate
            .lock()
            .map_err(|_| SignerError::Locked)?
            .admit(now)
    }

    fn record(
        &self,
        ec: bool,
        replica: usize,
        digest: &[u8],
        signature: &[u8],
    ) -> Result<(), SignerError> {
        let label = if ec {
            self.secp_label
                .lock()
                .map_err(|_| SignerError::Locked)?
                .clone()
        } else {
            self.ed_label.clone()
        };
        self.gate
            .lock()
            .map_err(|_| SignerError::Locked)?
            .record(&label, replica, digest, signature);
        Ok(())
    }

    fn sign_any(
        &self,
        ec: bool,
        mechanism: u64,
        payload: &[u8],
    ) -> Result<(usize, Vec<u8>), SignerError> {
        let desk_point = if ec {
            Some(
                self.secp_public
                    .lock()
                    .map_err(|_| SignerError::Locked)?
                    .clone(),
            )
        } else {
            None
        };
        let mut last = SignerError::Refused("hsm sign refused");
        for (index, member) in std::iter::once(self)
            .chain(self.failover.iter())
            .enumerate()
        {
            match member.sign_local(ec, mechanism, payload) {
                Ok(signature) => {
                    let signature = if let Some(point) = &desk_point {
                        match accept_ecdsa(&signature, payload, point) {
                            Ok(signature) => signature,
                            Err(err) => {
                                last = err;
                                continue;
                            }
                        }
                    } else {
                        signature
                    };
                    return Ok((index, signature));
                }
                Err(err) => last = err,
            }
        }
        Err(last)
    }

    fn sign_local(&self, ec: bool, mechanism: u64, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        let key = if ec {
            self.ec_key
                .lock()
                .map_err(|_| SignerError::Locked)?
                .ok_or(SignerError::Refused(
                    "hsm secp256k1 key is not on the token",
                ))?
        } else {
            self.key
        };
        self.with_session(|api, session| token_sign(api, session, key, mechanism, payload))
    }

    fn with_session<T>(
        &self,
        body: impl FnMut(&Pkcs11, CkSession) -> Result<T, SignerError>,
    ) -> Result<T, SignerError> {
        let mut body = body;
        let width = 1 + self.extra.len();
        let start = self.cursor.fetch_add(1, Ordering::Relaxed) % width;
        let mut last = SignerError::Refused("hsm sign refused");
        for offset in 0..width {
            let index = (start + offset) % width;
            let result = if index == 0 {
                let session = self.session.lock().map_err(|_| SignerError::Locked)?;
                body(&self.api, *session)
            } else {
                let session = self.extra[index - 1]
                    .lock()
                    .map_err(|_| SignerError::Locked)?;
                body(&self.api, *session)
            };
            match result {
                Ok(value) => return Ok(value),
                Err(err) => last = err,
            }
        }
        Err(last)
    }
}

impl Drop for HsmSigner {
    fn drop(&mut self) {
        if let Ok(primary) = self.session.get_mut()
            && *primary != 0
        {
            unsafe {
                let _ = (self.api.logout)(*primary);
                let _ = (self.api.close_session)(*primary);
            }
        }
        for session in &self.extra {
            if let Ok(session) = session.lock() {
                unsafe {
                    let _ = (self.api.close_session)(*session);
                }
            }
        }
        finalize_module(&self.api);
    }
}

struct SigningKeys {
    ed: Option<CkObject>,
    ec: Option<CkObject>,
}

fn open_logged_in(module: &Path, pin: &[u8]) -> Result<(Pkcs11, CkSlot, CkSession), SignerError> {
    if pin.is_empty() || !module.is_file() {
        return Err(SignerError::Refused("hsm://desk/signer token is not open"));
    }
    let api = load(module)?;
    unsafe {
        let mut args = CkCInitializeArgs {
            create_mutex: ptr::null_mut(),
            destroy_mutex: ptr::null_mut(),
            lock_mutex: ptr::null_mut(),
            unlock_mutex: ptr::null_mut(),
            flags: CKF_OS_LOCKING_OK,
            reserved: ptr::null_mut(),
        };
        let initialized = (api.initialize)((&mut args as *mut CkCInitializeArgs).cast());
        if initialized != CKR_OK {
            libc::dlclose(api._lib);
            if initialized == CKR_CANT_LOCK {
                return Err(SignerError::Refused(
                    "hsm module cannot lock a session pool",
                ));
            }
            return Err(SignerError::Refused("hsm initialize failed"));
        }
    }
    let slot = match initialized_slot(&api) {
        Ok(slot) => slot,
        Err(err) => {
            finalize_module(&api);
            return Err(err);
        }
    };
    let mut session = 0;
    let flags = CKF_SERIAL_SESSION | CKF_RW_SESSION;
    let opened =
        unsafe { (api.open_session)(slot, flags, ptr::null_mut(), ptr::null_mut(), &mut session) };
    if opened != CKR_OK {
        finalize_module(&api);
        return Err(SignerError::Refused("hsm session refused"));
    }
    let logged = unsafe { (api.login)(session, CKU_USER, pin.as_ptr(), pin.len() as u64) };
    if logged != CKR_OK {
        unsafe {
            let _ = (api.close_session)(session);
        }
        finalize_module(&api);
        return Err(SignerError::Refused("hsm login refused"));
    }
    Ok((api, slot, session))
}

fn close_session(api: &Pkcs11, session: CkSession) {
    unsafe {
        let _ = (api.logout)(session);
        let _ = (api.close_session)(session);
    }
    finalize_module(api);
}

fn pool_size() -> usize {
    match std::env::var("SKYE_PKCS11_POOL") {
        Ok(text) => match text.parse::<usize>() {
            Ok(value) => value.clamp(1, 16),
            Err(_) => 4,
        },
        Err(_) => 4,
    }
}

fn open_extra(
    api: &Pkcs11,
    slot: CkSlot,
    count: usize,
    pin: &[u8],
) -> Result<Vec<Mutex<CkSession>>, SignerError> {
    let mut extra: Vec<Mutex<CkSession>> = Vec::with_capacity(count);
    for _ in 0..count {
        let mut session = 0;
        let flags = CKF_SERIAL_SESSION | CKF_RW_SESSION;
        let opened = unsafe {
            (api.open_session)(slot, flags, ptr::null_mut(), ptr::null_mut(), &mut session)
        };
        if opened != CKR_OK {
            close_extra(api, &extra);
            return Err(SignerError::Refused("hsm session refused"));
        }
        let logged = unsafe { (api.login)(session, CKU_USER, pin.as_ptr(), pin.len() as u64) };
        if logged != CKR_OK && logged != CKR_USER_ALREADY_LOGGED_IN {
            unsafe {
                let _ = (api.close_session)(session);
            }
            close_extra(api, &extra);
            return Err(SignerError::Refused("hsm login refused"));
        }
        extra.push(Mutex::new(session));
    }
    Ok(extra)
}

fn close_extra(api: &Pkcs11, extra: &[Mutex<CkSession>]) {
    for session in extra {
        if let Ok(session) = session.lock() {
            unsafe {
                let _ = (api.close_session)(*session);
            }
        }
    }
}

fn label_ok(label: &str) -> bool {
    (1..=32).contains(&label.len())
        && label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

fn required_label(var: &str, default_label: &[u8]) -> Result<String, SignerError> {
    match std::env::var(var) {
        Ok(value) if label_ok(&value) => Ok(value),
        Ok(_) => Err(SignerError::Refused("hsm label rejected")),
        Err(_) => Ok(String::from_utf8_lossy(default_label).into_owned()),
    }
}

fn module_paths(primary: &str) -> Vec<PathBuf> {
    let mut paths = vec![PathBuf::from(primary)];
    if let Ok(more) = std::env::var("SKYE_PKCS11_MODULES") {
        for part in more.split(',') {
            let path = PathBuf::from(part.trim());
            if path.as_os_str().is_empty() || paths.iter().any(|have| same_module(have, &path)) {
                continue;
            }
            paths.push(path);
        }
    }
    paths
}

fn same_module(left: &Path, right: &Path) -> bool {
    if left == right {
        return true;
    }
    match (std::fs::canonicalize(left), std::fs::canonicalize(right)) {
        (Ok(left), Ok(right)) => left == right,
        _ => false,
    }
}

fn open_replicas(paths: &[PathBuf], pin: &[u8]) -> Result<HsmSigner, SignerError> {
    let mut opened = Vec::new();
    let mut last = SignerError::Refused("hsm://desk/signer token is not open");
    for path in paths {
        match HsmSigner::open(path, pin) {
            Ok(signer) => opened.push(signer),
            Err(err) => last = err,
        }
    }
    let mut opened = opened.into_iter();
    let Some(mut signer) = opened.next() else {
        return Err(last);
    };
    signer.failover = opened.collect();
    Ok(signer)
}

fn publish_public(edwards: bool, raw: &[u8]) -> Result<Vec<u8>, SignerError> {
    if edwards {
        if raw.len() == 32 {
            return Ok(raw.to_vec());
        }
        if let Some(inner) = secp::octet_string(raw)
            && inner.len() == 32
        {
            return Ok(inner.to_vec());
        }
        return Err(SignerError::Refused("hsm public key is not readable"));
    }
    secp::uncompressed(raw).map_err(|_| SignerError::Refused("hsm secp256k1 public key rejected"))
}

fn accept_ecdsa(signature: &[u8], digest: &[u8], point: &[u8]) -> Result<Vec<u8>, SignerError> {
    let mut compact = secp::compact_signature(signature)
        .map_err(|_| SignerError::Refused("hsm sign refused"))?
        .to_vec();
    secp::normalize_low_s(&mut compact).map_err(|_| SignerError::Refused("hsm sign refused"))?;
    secp::recovery_id(digest, &compact, point).map_err(|reason| {
        if reason == "secp256k1 public key rejected" {
            SignerError::Refused("hsm secp256k1 public key rejected")
        } else {
            SignerError::Refused("hsm recovery did not match the cached public key")
        }
    })?;
    Ok(compact)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeyCurve {
    Secp256k1,
    Ed25519,
    Other,
}

struct Candidate {
    handle: CkObject,
    label: String,
    curve: KeyCurve,
}

fn pick(
    keys: &[Candidate],
    curve: KeyCurve,
    wanted: &str,
) -> Result<Option<CkObject>, SignerError> {
    let same: Vec<&Candidate> = keys.iter().filter(|key| key.curve == curve).collect();
    if same.is_empty() {
        return Ok(None);
    }
    let labeled: Vec<&Candidate> = same
        .iter()
        .copied()
        .filter(|key| key.label == wanted)
        .collect();
    if labeled.len() > 1 {
        return Err(SignerError::Refused("hsm signing key label is ambiguous"));
    }
    if let Some(key) = labeled.first() {
        return Ok(Some(key.handle));
    }
    if same.len() == 1 {
        return Ok(Some(same[0].handle));
    }
    Err(SignerError::Refused("hsm signing key label is ambiguous"))
}

fn object_label(api: &Pkcs11, session: CkSession, object: CkObject) -> String {
    read_bytes(api, session, object, CKA_LABEL)
        .map(|bytes| padded_text(&bytes))
        .unwrap_or_default()
}

fn curve_of(
    api: &Pkcs11,
    session: CkSession,
    object: CkObject,
    label: &str,
    secp_label: &str,
    ed_label: &str,
) -> KeyCurve {
    if key_type(api, session, object) == Some(CKK_EC_EDWARDS) {
        return KeyCurve::Ed25519;
    }
    match ec_params(api, session, object) {
        Some(params) if params.as_slice() == SECP256K1_PARAMS => KeyCurve::Secp256k1,
        Some(params) if params.as_slice() == ED25519_PARAMS => KeyCurve::Ed25519,
        Some(_) => KeyCurve::Other,
        None if label == secp_label => KeyCurve::Secp256k1,
        None if label == ed_label => KeyCurve::Ed25519,
        None => KeyCurve::Other,
    }
}

fn ec_params(api: &Pkcs11, session: CkSession, object: CkObject) -> Option<Vec<u8>> {
    if let Ok(params) = read_bytes(api, session, object, CKA_EC_PARAMS) {
        return Some(params);
    }
    let id = read_bytes(api, session, object, CKA_ID).ok()?;
    let public = find_public_by_id(api, session, &id).ok()?;
    read_bytes(api, session, public, CKA_EC_PARAMS).ok()
}

fn non_fips_rejection(code: u64) -> bool {
    matches!(
        code,
        CKR_MECHANISM_INVALID
            | CKR_FUNCTION_NOT_SUPPORTED
            | CKR_TEMPLATE_INCONSISTENT
            | CKR_MECHANISM_PARAM_INVALID
    )
}

fn finalize_module(api: &Pkcs11) {
    unsafe {
        let _ = (api.finalize)(ptr::null_mut());
        libc::dlclose(api._lib);
    }
}

fn initialized_slot(api: &Pkcs11) -> Result<CkSlot, SignerError> {
    let mut count = 0;
    let listed = unsafe { (api.get_slot_list)(1, ptr::null_mut(), &mut count) };
    if listed != CKR_OK || count == 0 {
        return Err(SignerError::Refused("hsm://desk/signer token is not open"));
    }
    let mut slots = vec![0; count as usize];
    let filled = unsafe { (api.get_slot_list)(1, slots.as_mut_ptr(), &mut count) };
    if filled != CKR_OK || slots.is_empty() {
        return Err(SignerError::Refused("hsm://desk/signer token is not open"));
    }
    let wanted = std::env::var("SKYE_PKCS11_TOKEN_LABEL").ok();
    let mut fallback = None;
    for slot in slots.into_iter().take(count as usize) {
        let Some(info) = token_info(api, slot) else {
            continue;
        };
        if info.flags & CKF_TOKEN_INITIALIZED == 0 {
            continue;
        }
        let label = padded_text(&info.label);
        if let Some(wanted) = wanted.as_deref() {
            if label == wanted {
                return Ok(slot);
            }
            continue;
        }
        if label == "skye-desk" {
            return Ok(slot);
        }
        if fallback.is_none() {
            fallback = Some(slot);
        }
    }
    fallback.ok_or(SignerError::Refused("hsm://desk/signer token is not open"))
}

fn token_info(api: &Pkcs11, slot: CkSlot) -> Option<CkTokenInfo> {
    let mut info = CkTokenInfo {
        label: [0; 32],
        manufacturer_id: [0; 32],
        model: [0; 16],
        serial_number: [0; 16],
        flags: 0,
        max_session_count: 0,
        session_count: 0,
        max_rw_session_count: 0,
        rw_session_count: 0,
        max_pin_len: 0,
        min_pin_len: 0,
        total_public_memory: 0,
        free_public_memory: 0,
        total_private_memory: 0,
        free_private_memory: 0,
        hardware_version: CkVersion { major: 0, minor: 0 },
        firmware_version: CkVersion { major: 0, minor: 0 },
        utc_time: [0; 16],
    };
    let read = unsafe { (api.get_token_info)(slot, &mut info) };
    if read == CKR_OK { Some(info) } else { None }
}

fn padded_text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .trim_end_matches([' ', '\0'])
        .to_string()
}

fn find_signing_keys(
    api: &Pkcs11,
    session: CkSession,
    secp_label: &str,
    ed_label: &str,
) -> Result<SigningKeys, SignerError> {
    let objects = find_objects(api, session, CKO_PRIVATE_KEY)?;
    let mut candidates = Vec::new();
    for object in objects {
        if !can_sign(api, session, object) {
            continue;
        }
        let label = object_label(api, session, object);
        let curve = curve_of(api, session, object, &label, secp_label, ed_label);
        if curve == KeyCurve::Other {
            continue;
        }
        candidates.push(Candidate {
            handle: object,
            label,
            curve,
        });
    }
    let ed = pick(&candidates, KeyCurve::Ed25519, ed_label)?;
    let ec = pick(&candidates, KeyCurve::Secp256k1, secp_label)?;
    if ed.is_none() && ec.is_none() {
        return Err(SignerError::Refused("hsm signing key is not on the token"));
    }
    Ok(SigningKeys { ed, ec })
}

fn find_objects(
    api: &Pkcs11,
    session: CkSession,
    class: u64,
) -> Result<Vec<CkObject>, SignerError> {
    let mut class_value = class;
    let mut template = [CkAttribute {
        kind: CKA_CLASS,
        value: (&mut class_value as *mut u64).cast(),
        value_len: 8,
    }];
    let started = unsafe { (api.find_objects_init)(session, template.as_mut_ptr(), 1) };
    if started != CKR_OK {
        return Err(SignerError::Refused("hsm key search refused"));
    }
    let mut found_objects = Vec::new();
    loop {
        let mut object = 0;
        let mut found = 0;
        let listed = unsafe { (api.find_objects)(session, &mut object, 1, &mut found) };
        if listed != CKR_OK {
            let _ = unsafe { (api.find_objects_final)(session) };
            return Err(SignerError::Refused("hsm key search refused"));
        }
        if found == 0 {
            break;
        }
        found_objects.push(object);
        if found_objects.len() >= 64 {
            break;
        }
    }
    let _ = unsafe { (api.find_objects_final)(session) };
    Ok(found_objects)
}

fn can_sign(api: &Pkcs11, session: CkSession, object: CkObject) -> bool {
    read_bool(api, session, object, CKA_SIGN).unwrap_or(false)
}

fn key_type(api: &Pkcs11, session: CkSession, object: CkObject) -> Option<u64> {
    read_ulong(api, session, object, CKA_KEY_TYPE)
}

fn generate_missing_keys(api: &Pkcs11, session: CkSession) -> Result<(), SignerError> {
    let secp_label = required_label("SKYE_PKCS11_SECP_LABEL", SECP256K1_LABEL)?;
    let ed_label = required_label("SKYE_PKCS11_ED25519_LABEL", ED25519_LABEL)?;
    let keys = find_signing_keys(api, session, &secp_label, &ed_label)
        .unwrap_or(SigningKeys { ed: None, ec: None });
    if keys.ed.is_none() {
        generate_ed25519(api, session, ed_label.as_bytes())?;
    }
    if keys.ec.is_none() {
        generate_secp256k1(api, session, secp_label.as_bytes())?;
    }
    Ok(())
}

fn generate_ed25519(api: &Pkcs11, session: CkSession, label: &[u8]) -> Result<(), SignerError> {
    let id: &[u8] = if label == ED25519_LABEL {
        ED25519_ID
    } else {
        label
    };
    if generate_pair(
        api,
        session,
        CKM_EC_EDWARDS_KEY_PAIR_GEN,
        CKK_EC_EDWARDS,
        ED25519_PARAMS,
        id,
        label,
    )
    .is_ok()
    {
        return Ok(());
    }
    generate_pair(
        api,
        session,
        CKM_EC_KEY_PAIR_GEN,
        CKK_EC_EDWARDS,
        ED25519_PARAMS,
        id,
        label,
    )
    .map(|_| ())
}

fn generate_secp256k1(api: &Pkcs11, session: CkSession, label: &[u8]) -> Result<(), SignerError> {
    let id: &[u8] = if label == SECP256K1_LABEL {
        SECP256K1_ID
    } else {
        label
    };
    generate_pair(
        api,
        session,
        CKM_EC_KEY_PAIR_GEN,
        CKK_EC,
        SECP256K1_PARAMS,
        id,
        label,
    )
    .map(|_| ())
}

fn generate_pair(
    api: &Pkcs11,
    session: CkSession,
    mechanism_id: u64,
    key_type: u64,
    params: &[u8],
    id: &[u8],
    label: &[u8],
) -> Result<CkObject, SignerError> {
    let mut mechanism = CkMechanism {
        mechanism: mechanism_id,
        parameter: ptr::null_mut(),
        parameter_len: 0,
    };
    let mut public_class = CKO_PUBLIC_KEY;
    let mut private_class = CKO_PRIVATE_KEY;
    let mut public_type = key_type;
    let mut private_type = key_type;
    let mut token = 1_u8;
    let mut private = 1_u8;
    let mut sensitive = 1_u8;
    let mut extractable = 0_u8;
    let mut derive = 0_u8;
    let mut sign = 1_u8;
    let mut verify = 1_u8;
    let secp = params == SECP256K1_PARAMS;
    let mut params = params.to_vec();
    let mut id = id.to_vec();
    let mut public_label = label.to_vec();
    let mut private_label = label.to_vec();
    let mut public_id = id.clone();
    let mut public_template = [
        ulong_attr(CKA_CLASS, &mut public_class),
        ulong_attr(CKA_KEY_TYPE, &mut public_type),
        bool_attr(CKA_TOKEN, &mut token),
        bool_attr(CKA_VERIFY, &mut verify),
        bytes_attr(CKA_EC_PARAMS, &mut params),
        bytes_attr(CKA_ID, &mut public_id),
        bytes_attr(CKA_LABEL, &mut public_label),
    ];
    let mut private_template = [
        ulong_attr(CKA_CLASS, &mut private_class),
        ulong_attr(CKA_KEY_TYPE, &mut private_type),
        bool_attr(CKA_TOKEN, &mut token),
        bool_attr(CKA_PRIVATE, &mut private),
        bool_attr(CKA_SENSITIVE, &mut sensitive),
        bool_attr(CKA_EXTRACTABLE, &mut extractable),
        bool_attr(CKA_DERIVE, &mut derive),
        bool_attr(CKA_SIGN, &mut sign),
        bytes_attr(CKA_ID, &mut id),
        bytes_attr(CKA_LABEL, &mut private_label),
    ];
    let mut public_key = 0;
    let mut private_key = 0;
    let generated = unsafe {
        (api.generate_key_pair)(
            session,
            &mut mechanism,
            public_template.as_mut_ptr(),
            public_template.len() as u64,
            private_template.as_mut_ptr(),
            private_template.len() as u64,
            &mut public_key,
            &mut private_key,
        )
    };
    if generated != CKR_OK || public_key == 0 || private_key == 0 {
        if secp && non_fips_rejection(generated) {
            return Err(SignerError::Refused(
                "secp256k1 is non-FIPS; enable non-FIPS algorithms on the partition",
            ));
        }
        return Err(SignerError::Refused("hsm key generation refused"));
    }
    Ok(private_key)
}

fn ulong_attr(kind: u64, value: &mut u64) -> CkAttribute {
    CkAttribute {
        kind,
        value: (value as *mut u64).cast(),
        value_len: 8,
    }
}

fn bool_attr(kind: u64, value: &mut u8) -> CkAttribute {
    CkAttribute {
        kind,
        value: (value as *mut u8).cast(),
        value_len: 1,
    }
}

fn bytes_attr(kind: u64, value: &mut [u8]) -> CkAttribute {
    CkAttribute {
        kind,
        value: value.as_mut_ptr().cast(),
        value_len: value.len() as u64,
    }
}

fn token_sign(
    api: &Pkcs11,
    session: CkSession,
    key: CkObject,
    mechanism_id: u64,
    payload: &[u8],
) -> Result<Vec<u8>, SignerError> {
    if secp::hashed_ecdsa(mechanism_id) {
        return Err(SignerError::Refused(
            "hashed ECDSA is refused; pre-hash and use CKM_ECDSA",
        ));
    }
    let mut mechanism = CkMechanism {
        mechanism: mechanism_id,
        parameter: ptr::null_mut(),
        parameter_len: 0,
    };
    let started = unsafe { (api.sign_init)(session, &mut mechanism, key) };
    if started != CKR_OK {
        return Err(SignerError::Refused("hsm sign init refused"));
    }
    let mut len = 0;
    let sized = unsafe {
        (api.sign)(
            session,
            payload.as_ptr(),
            payload.len() as u64,
            ptr::null_mut(),
            &mut len,
        )
    };
    if sized != CKR_OK || len == 0 || len > 256 {
        return Err(SignerError::Refused("hsm sign refused"));
    }
    let mut signature = vec![0_u8; len as usize];
    let wrote = unsafe {
        (api.sign)(
            session,
            payload.as_ptr(),
            payload.len() as u64,
            signature.as_mut_ptr(),
            &mut len,
        )
    };
    if wrote != CKR_OK {
        return Err(SignerError::Refused("hsm sign refused"));
    }
    signature.truncate(len as usize);
    Ok(signature)
}

fn load(module: &Path) -> Result<Pkcs11, SignerError> {
    let path = CString::new(module.to_string_lossy().as_bytes())
        .map_err(|_| SignerError::Refused("hsm module path rejected"))?;
    let lib = unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_NOW) };
    if lib.is_null() {
        return Err(SignerError::Refused("hsm://desk/signer token is not open"));
    }
    Ok(Pkcs11 {
        _lib: lib,
        initialize: symbol(lib, b"C_Initialize\0")?,
        finalize: symbol(lib, b"C_Finalize\0")?,
        get_slot_list: symbol(lib, b"C_GetSlotList\0")?,
        get_token_info: symbol(lib, b"C_GetTokenInfo\0")?,
        open_session: symbol(lib, b"C_OpenSession\0")?,
        close_session: symbol(lib, b"C_CloseSession\0")?,
        login: symbol(lib, b"C_Login\0")?,
        logout: symbol(lib, b"C_Logout\0")?,
        find_objects_init: symbol(lib, b"C_FindObjectsInit\0")?,
        find_objects: symbol(lib, b"C_FindObjects\0")?,
        find_objects_final: symbol(lib, b"C_FindObjectsFinal\0")?,
        sign_init: symbol(lib, b"C_SignInit\0")?,
        sign: symbol(lib, b"C_Sign\0")?,
        get_attribute_value: symbol(lib, b"C_GetAttributeValue\0")?,
        generate_key_pair: symbol(lib, b"C_GenerateKeyPair\0")?,
    })
}

fn read_public_key(
    api: &Pkcs11,
    session: CkSession,
    key: CkObject,
) -> Result<Vec<u8>, SignerError> {
    if let Ok(id) = read_bytes(api, session, key, CKA_ID)
        && let Ok(public) = find_public_by_id(api, session, &id)
    {
        if let Ok(point) = read_bytes(api, session, public, CKA_EC_POINT) {
            return Ok(point);
        }
        if let Ok(value) = read_bytes(api, session, public, CKA_VALUE) {
            return Ok(value);
        }
    }
    if let Ok(point) = read_bytes(api, session, key, CKA_EC_POINT) {
        return Ok(point);
    }
    Err(SignerError::Refused("hsm public key is not readable"))
}

fn find_public_by_id(api: &Pkcs11, session: CkSession, id: &[u8]) -> Result<CkObject, SignerError> {
    let mut class = CKO_PUBLIC_KEY;
    let mut id = id.to_vec();
    let mut template = [
        ulong_attr(CKA_CLASS, &mut class),
        bytes_attr(CKA_ID, &mut id),
    ];
    let started = unsafe { (api.find_objects_init)(session, template.as_mut_ptr(), 2) };
    if started != CKR_OK {
        return Err(SignerError::Refused("hsm key search refused"));
    }
    let mut object = 0;
    let mut found = 0;
    let listed = unsafe { (api.find_objects)(session, &mut object, 1, &mut found) };
    let _ = unsafe { (api.find_objects_final)(session) };
    if listed != CKR_OK || found == 0 {
        return Err(SignerError::Refused("hsm public key is not readable"));
    }
    Ok(object)
}

fn read_bytes(
    api: &Pkcs11,
    session: CkSession,
    object: CkObject,
    kind: u64,
) -> Result<Vec<u8>, SignerError> {
    let mut attribute = CkAttribute {
        kind,
        value: ptr::null_mut(),
        value_len: 0,
    };
    let sized = unsafe { (api.get_attribute_value)(session, object, &mut attribute, 1) };
    if sized != CKR_OK || attribute.value_len == 0 || attribute.value_len > 256 {
        return Err(SignerError::Refused("hsm public key is not readable"));
    }
    let mut value = vec![0_u8; attribute.value_len as usize];
    attribute.value = value.as_mut_ptr().cast();
    let read = unsafe { (api.get_attribute_value)(session, object, &mut attribute, 1) };
    if read != CKR_OK || attribute.value_len == 0 || attribute.value_len > 256 {
        return Err(SignerError::Refused("hsm public key is not readable"));
    }
    value.truncate(attribute.value_len as usize);
    Ok(value)
}

fn read_ulong(api: &Pkcs11, session: CkSession, object: CkObject, kind: u64) -> Option<u64> {
    let mut value = 0_u64;
    let mut attribute = ulong_attr(kind, &mut value);
    let read = unsafe { (api.get_attribute_value)(session, object, &mut attribute, 1) };
    if read == CKR_OK { Some(value) } else { None }
}

fn read_bool(api: &Pkcs11, session: CkSession, object: CkObject, kind: u64) -> Option<bool> {
    let mut value = 0_u8;
    let mut attribute = bool_attr(kind, &mut value);
    let read = unsafe { (api.get_attribute_value)(session, object, &mut attribute, 1) };
    if read == CKR_OK {
        Some(value != 0)
    } else {
        None
    }
}

fn symbol<T>(lib: *mut c_void, name: &[u8]) -> Result<T, SignerError> {
    let ptr = unsafe { libc::dlsym(lib, name.as_ptr().cast()) };
    if ptr.is_null() {
        unsafe {
            libc::dlclose(lib);
        }
        return Err(SignerError::Refused(
            "hsm module is missing a PKCS#11 entry",
        ));
    }
    Ok(unsafe { std::mem::transmute_copy(&ptr) })
}

fn key_id_of(public_key: &[u8]) -> String {
    let digest = Sha256::digest(public_key);
    digest
        .iter()
        .take(8)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_module_leaves_the_token_closed() {
        let err = HsmSigner::open(Path::new("/no/such/pkcs11.so"), b"pin");
        assert!(err.is_err());
    }

    #[test]
    fn the_labeled_key_wins_and_two_unlabeled_keys_are_refused() {
        let labeled = vec![
            Candidate {
                handle: 1,
                label: "other".into(),
                curve: KeyCurve::Secp256k1,
            },
            Candidate {
                handle: 2,
                label: "skye-desk-secp256k1".into(),
                curve: KeyCurve::Secp256k1,
            },
        ];
        assert_eq!(
            pick(&labeled, KeyCurve::Secp256k1, "skye-desk-secp256k1").expect("pick"),
            Some(2)
        );
        let ambiguous = vec![
            Candidate {
                handle: 1,
                label: "a".into(),
                curve: KeyCurve::Secp256k1,
            },
            Candidate {
                handle: 2,
                label: "b".into(),
                curve: KeyCurve::Secp256k1,
            },
        ];
        assert!(pick(&ambiguous, KeyCurve::Secp256k1, "skye-desk-secp256k1").is_err());
        let only = vec![Candidate {
            handle: 9,
            label: "vendor".into(),
            curve: KeyCurve::Ed25519,
        }];
        assert_eq!(
            pick(&only, KeyCurve::Ed25519, "skye-desk-ed25519").expect("one"),
            Some(9)
        );
        assert_eq!(
            pick(&only, KeyCurve::Secp256k1, "skye-desk-secp256k1").expect("none"),
            None
        );
    }

    #[test]
    #[ignore = "requires a provisioned SoftHSM token"]
    fn softhsm_token_signs_without_exporting_the_private_key() {
        if std::env::var("SKYE_HSM_TEST").ok().as_deref() != Some("1") {
            return;
        }
        let module = std::env::var("SKYE_PKCS11_MODULE").expect("module");
        let mut pin = std::env::var("SKYE_PKCS11_PIN").expect("pin");
        HsmSigner::ensure_signing_keys(Path::new(&module), pin.as_bytes()).expect("generate");
        let signer = HsmSigner::open(Path::new(&module), pin.as_bytes()).expect("open");
        let mut risk = [1u8; 32];
        let mut safety = [2u8; 32];
        risk[0] = 1;
        safety[0] = 2;
        let exp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_secs()
            .saturating_add(60);
        signer.present_grant("desk-risk", &risk, exp).expect("risk");
        signer
            .present_grant("desk-safety", &safety, exp)
            .expect("safety");
        pin.zeroize();
        let public_key = signer.public_key().expect("public");
        assert!(!public_key.is_empty());
        let signature = signer
            .sign(b"skye-arr/trading/v1", b"hsm-test")
            .expect("sign");
        assert_eq!(signature.len(), 64);
        let digest = [7_u8; 32];
        let chain = signer.sign_chain(&digest).expect("chain");
        assert_eq!(chain.len(), 64);
    }
}
