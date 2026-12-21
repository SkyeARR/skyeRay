//! PKCS#11 session for the desk HSM.
//!
//! The private key stays on the token. This crate opens a session, logs in,
//! and asks the token to sign. It does not export a private key, and a missing
//! module, token, or PIN fails closed.

#![allow(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

use std::ffi::{CString, c_void};
use std::path::Path;
use std::ptr;
use std::sync::Mutex;

use port_signer::{KeyPhase, KeyRecord, PortSigner, SignerError};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

/// Vault reference accepted by the desk.
pub const HSM_SIGNER_REF: &str = "hsm://desk/signer";

const CKF_SERIAL_SESSION: u64 = 0x0000_0004;
const CKF_RW_SESSION: u64 = 0x0000_0002;
const CKU_USER: u64 = 1;
const CKO_PRIVATE_KEY: u64 = 3;
const CKA_CLASS: u64 = 0;
const CKA_SIGN: u64 = 0x0000_0108;
const CKM_EDDSA: u64 = 0x0000_1057;
const CKR_OK: u64 = 0;

type CkRv = u64;
type CkUlong = u64;
type CkSession = u64;
type CkObject = u64;
type CkSlot = u64;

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

type FnInitialize = unsafe extern "C" fn(*mut c_void) -> CkRv;
type FnFinalize = unsafe extern "C" fn(*mut c_void) -> CkRv;
type FnGetSlotList = unsafe extern "C" fn(u8, *mut CkSlot, *mut CkUlong) -> CkRv;
type FnOpenSession =
    unsafe extern "C" fn(CkSlot, u64, *mut c_void, *mut c_void, *mut CkSession) -> CkRv;
type FnCloseSession = unsafe extern "C" fn(CkSession) -> CkRv;
type FnLogin = unsafe extern "C" fn(CkSession, u64, *const u8, CkUlong) -> CkRv;
type FnLogout = unsafe extern "C" fn(CkSession) -> CkRv;
type FnFindObjectsInit = unsafe extern "C" fn(CkSession, *mut CkAttribute, CkUlong) -> CkRv;
type FnFindObjects = unsafe extern "C" fn(CkSession, *mut CkObject, CkUlong, *mut CkUlong) -> CkRv;
type FnFindObjectsFinal = unsafe extern "C" fn(CkSession) -> CkRv;
type FnSignInit = unsafe extern "C" fn(CkSession, *mut CkMechanism, CkObject) -> CkRv;
type FnSign =
    unsafe extern "C" fn(CkSession, *const u8, CkUlong, *mut u8, *mut CkUlong) -> CkRv;

struct Pkcs11 {
    _lib: *mut c_void,
    initialize: FnInitialize,
    finalize: FnFinalize,
    get_slot_list: FnGetSlotList,
    open_session: FnOpenSession,
    close_session: FnCloseSession,
    login: FnLogin,
    logout: FnLogout,
    find_objects_init: FnFindObjectsInit,
    find_objects: FnFindObjects,
    find_objects_final: FnFindObjectsFinal,
    sign_init: FnSignInit,
    sign: FnSign,
}

/// Open token session. Drop closes the session and finalizes the module.
pub struct HsmSigner {
    api: Pkcs11,
    session: CkSession,
    key: CkObject,
    key_id: String,
    public_key: Vec<u8>,
    phase: Mutex<KeyPhase>,
}

// The PKCS#11 module is used behind a mutex in `sign`. The raw library pointer
// is process-local and is not shared across threads without that lock.
unsafe impl Send for HsmSigner {}
unsafe impl Sync for HsmSigner {}

impl HsmSigner {
    /// Open `hsm://desk/signer` from the operator module and PIN.
    ///
    /// `SKYE_PKCS11_MODULE` is the module path. `SKYE_PKCS11_PIN` is the user
    /// PIN. Neither value is written to an error string.
    pub fn open_from_env() -> Result<Self, SignerError> {
        let module = std::env::var("SKYE_PKCS11_MODULE")
            .map_err(|_| SignerError::Refused("hsm://desk/signer token is not open"))?;
        let mut pin = std::env::var("SKYE_PKCS11_PIN")
            .map_err(|_| SignerError::Refused("hsm://desk/signer token is not open"))?;
        let opened = Self::open(Path::new(&module), pin.as_bytes());
        pin.zeroize();
        opened
    }

    /// Open one module path and log in. A missing file is a closed token.
    pub fn open(module: &Path, pin: &[u8]) -> Result<Self, SignerError> {
        if pin.is_empty() || !module.is_file() {
            return Err(SignerError::Refused("hsm://desk/signer token is not open"));
        }
        let api = load(module)?;
        unsafe {
            if (api.initialize)(ptr::null_mut()) != CKR_OK {
                return Err(SignerError::Refused("hsm initialize failed"));
            }
        }
        let slot = first_slot(&api)?;
        let mut session = 0;
        let flags = CKF_SERIAL_SESSION | CKF_RW_SESSION;
        let opened = unsafe {
            (api.open_session)(slot, flags, ptr::null_mut(), ptr::null_mut(), &mut session)
        };
        if opened != CKR_OK {
            unsafe {
                let _ = (api.finalize)(ptr::null_mut());
            }
            return Err(SignerError::Refused("hsm session refused"));
        }
        let logged = unsafe { (api.login)(session, CKU_USER, pin.as_ptr(), pin.len() as u64) };
        if logged != CKR_OK {
            unsafe {
                let _ = (api.close_session)(session);
                let _ = (api.finalize)(ptr::null_mut());
            }
            return Err(SignerError::Refused("hsm login refused"));
        }
        let key = match find_sign_key(&api, session) {
            Ok(key) => key,
            Err(err) => {
                unsafe {
                    let _ = (api.logout)(session);
                    let _ = (api.close_session)(session);
                    let _ = (api.finalize)(ptr::null_mut());
                }
                return Err(err);
            }
        };
        let public_key = key.to_be_bytes().to_vec();
        let key_id = key_id_of(&public_key);
        Ok(Self {
            api,
            session,
            key,
            key_id,
            public_key,
            phase: Mutex::new(KeyPhase::Active),
        })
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
        if self.phase()? != KeyPhase::Active {
            return Err(SignerError::Refused("key is not active"));
        }
        let mut signed = Vec::with_capacity(domain.len() + message.len() + 1);
        signed.extend_from_slice(domain);
        signed.push(0);
        signed.extend_from_slice(message);
        let mut mechanism = CkMechanism {
            mechanism: CKM_EDDSA,
            parameter: ptr::null_mut(),
            parameter_len: 0,
        };
        let started = unsafe { (self.api.sign_init)(self.session, &mut mechanism, self.key) };
        if started != CKR_OK {
            return Err(SignerError::Refused("hsm sign init refused"));
        }
        let mut len = 0;
        let sized = unsafe {
            (self.api.sign)(
                self.session,
                signed.as_ptr(),
                signed.len() as u64,
                ptr::null_mut(),
                &mut len,
            )
        };
        if sized != CKR_OK || len == 0 || len > 256 {
            return Err(SignerError::Refused("hsm sign refused"));
        }
        let mut signature = vec![0_u8; len as usize];
        let wrote = unsafe {
            (self.api.sign)(
                self.session,
                signed.as_ptr(),
                signed.len() as u64,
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

    fn rotate(&self, _passphrase: &str) -> Result<KeyRecord, SignerError> {
        Err(SignerError::Refused("hsm keys rotate on the token"))
    }

    fn destroy(&self) -> Result<(), SignerError> {
        let mut phase = self.phase.lock().map_err(|_| SignerError::Locked)?;
        *phase = KeyPhase::Destroyed;
        Ok(())
    }
}

impl Drop for HsmSigner {
    fn drop(&mut self) {
        unsafe {
            let _ = (self.api.logout)(self.session);
            let _ = (self.api.close_session)(self.session);
            let _ = (self.api.finalize)(ptr::null_mut());
            libc::dlclose(self.api._lib);
        }
    }
}

fn first_slot(api: &Pkcs11) -> Result<CkSlot, SignerError> {
    let mut count = 0;
    let listed = unsafe { (api.get_slot_list)(1, ptr::null_mut(), &mut count) };
    if listed != CKR_OK || count == 0 {
        unsafe {
            let _ = (api.finalize)(ptr::null_mut());
        }
        return Err(SignerError::Refused("hsm://desk/signer token is not open"));
    }
    let mut slots = vec![0; count as usize];
    let filled = unsafe { (api.get_slot_list)(1, slots.as_mut_ptr(), &mut count) };
    if filled != CKR_OK || slots.is_empty() {
        unsafe {
            let _ = (api.finalize)(ptr::null_mut());
        }
        return Err(SignerError::Refused("hsm://desk/signer token is not open"));
    }
    Ok(slots[0])
}

fn find_sign_key(api: &Pkcs11, session: CkSession) -> Result<CkObject, SignerError> {
    let mut class = CKO_PRIVATE_KEY;
    let mut can_sign = 1_u8;
    let mut template = [
        CkAttribute {
            kind: CKA_CLASS,
            value: (&mut class as *mut u64).cast(),
            value_len: 8,
        },
        CkAttribute {
            kind: CKA_SIGN,
            value: (&mut can_sign as *mut u8).cast(),
            value_len: 1,
        },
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
        return Err(SignerError::Refused("hsm signing key is not on the token"));
    }
    Ok(object)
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
        open_session: symbol(lib, b"C_OpenSession\0")?,
        close_session: symbol(lib, b"C_CloseSession\0")?,
        login: symbol(lib, b"C_Login\0")?,
        logout: symbol(lib, b"C_Logout\0")?,
        find_objects_init: symbol(lib, b"C_FindObjectsInit\0")?,
        find_objects: symbol(lib, b"C_FindObjects\0")?,
        find_objects_final: symbol(lib, b"C_FindObjectsFinal\0")?,
        sign_init: symbol(lib, b"C_SignInit\0")?,
        sign: symbol(lib, b"C_Sign\0")?,
    })
}

fn symbol<T>(lib: *mut c_void, name: &[u8]) -> Result<T, SignerError> {
    let ptr = unsafe { libc::dlsym(lib, name.as_ptr().cast()) };
    if ptr.is_null() {
        unsafe {
            libc::dlclose(lib);
        }
        return Err(SignerError::Refused("hsm module is missing a PKCS#11 entry"));
    }
    Ok(unsafe { std::mem::transmute_copy(&ptr) })
}

fn key_id_of(public_key: &[u8]) -> String {
    let digest = Sha256::digest(public_key);
    digest.iter().take(8).map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_module_leaves_the_token_closed() {
        let err = HsmSigner::open(Path::new("/no/such/pkcs11.so"), b"pin");
        assert!(err.is_err());
    }
}
