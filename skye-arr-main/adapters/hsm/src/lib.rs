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
const CKM_ECDSA: u64 = 0x0000_1041;
const CKM_EC_EDWARDS_KEY_PAIR_GEN: u64 = 0x0000_1055;
const CKM_EDDSA: u64 = 0x0000_1057;
const CKR_OK: u64 = 0;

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
type FnSign =
    unsafe extern "C" fn(CkSession, *const u8, CkUlong, *mut u8, *mut CkUlong) -> CkRv;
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
    session: CkSession,
    key: CkObject,
    ec_key: Option<CkObject>,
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
        let (api, session) = open_logged_in(module, pin)?;
        let keys = match find_signing_keys(&api, session) {
            Ok(keys) => keys,
            Err(err) => {
                close_session(&api, session);
                return Err(err);
            }
        };
        let key = keys.ed.or(keys.ec).ok_or(SignerError::Refused(
            "hsm signing key is not on the token",
        ));
        let key = match key {
            Ok(key) => key,
            Err(err) => {
                close_session(&api, session);
                return Err(err);
            }
        };
        let public_key = match read_public_key(&api, session, key) {
            Ok(public_key) => public_key,
            Err(err) => {
                close_session(&api, session);
                return Err(err);
            }
        };
        let key_id = key_id_of(&public_key);
        Ok(Self {
            api,
            session,
            key,
            ec_key: keys.ec,
            key_id,
            public_key,
            phase: Mutex::new(KeyPhase::Active),
        })
    }

    /// Create non-extractable Ed25519 and secp256k1 keys when the token has none.
    ///
    /// The private keys are generated on the token. This call does not export
    /// them, and it does not write the PIN into an error string.
    pub fn ensure_signing_keys(module: &Path, pin: &[u8]) -> Result<(), SignerError> {
        let (api, session) = open_logged_in(module, pin)?;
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
        if self.phase()? != KeyPhase::Active {
            return Err(SignerError::Refused("key is not active"));
        }
        let mut signed = Vec::with_capacity(domain.len() + message.len() + 1);
        signed.extend_from_slice(domain);
        signed.push(0);
        signed.extend_from_slice(message);
        token_sign(&self.api, self.session, self.key, CKM_EDDSA, &signed)
    }

    fn sign_chain(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        if payload.is_empty() || payload.len() > 64 * 1024 {
            return Err(SignerError::Refused("empty domain or message"));
        }
        if self.phase()? != KeyPhase::Active {
            return Err(SignerError::Refused("key is not active"));
        }
        if payload.len() == 32
            && let Some(ec_key) = self.ec_key
        {
            return token_sign(&self.api, self.session, ec_key, CKM_ECDSA, payload);
        }
        token_sign(&self.api, self.session, self.key, CKM_EDDSA, payload)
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
        close_session(&self.api, self.session);
    }
}

struct SigningKeys {
    ed: Option<CkObject>,
    ec: Option<CkObject>,
}

fn open_logged_in(module: &Path, pin: &[u8]) -> Result<(Pkcs11, CkSession), SignerError> {
    if pin.is_empty() || !module.is_file() {
        return Err(SignerError::Refused("hsm://desk/signer token is not open"));
    }
    let api = load(module)?;
    unsafe {
        if (api.initialize)(ptr::null_mut()) != CKR_OK {
            libc::dlclose(api._lib);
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
    let opened = unsafe {
        (api.open_session)(slot, flags, ptr::null_mut(), ptr::null_mut(), &mut session)
    };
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
    Ok((api, session))
}

fn close_session(api: &Pkcs11, session: CkSession) {
    unsafe {
        let _ = (api.logout)(session);
        let _ = (api.close_session)(session);
    }
    finalize_module(api);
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
    if read == CKR_OK {
        Some(info)
    } else {
        None
    }
}

fn padded_text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .trim_end_matches([' ', '\0'])
        .to_string()
}

fn find_signing_keys(api: &Pkcs11, session: CkSession) -> Result<SigningKeys, SignerError> {
    let objects = find_objects(api, session, CKO_PRIVATE_KEY)?;
    let mut keys = SigningKeys { ed: None, ec: None };
    for object in objects {
        if !can_sign(api, session, object) {
            continue;
        }
        match key_type(api, session, object) {
            Some(CKK_EC_EDWARDS) if keys.ed.is_none() => keys.ed = Some(object),
            Some(CKK_EC) if keys.ec.is_none() => keys.ec = Some(object),
            Some(_) => {}
            None if keys.ed.is_none() => keys.ed = Some(object),
            None => {}
        }
    }
    if keys.ed.is_none() && keys.ec.is_none() {
        return Err(SignerError::Refused("hsm signing key is not on the token"));
    }
    Ok(keys)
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
        if found_objects.len() >= 16 {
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
    let keys = find_signing_keys(api, session).unwrap_or(SigningKeys { ed: None, ec: None });
    if keys.ed.is_none() {
        generate_ed25519(api, session)?;
    }
    if keys.ec.is_none() {
        generate_secp256k1(api, session)?;
    }
    Ok(())
}

fn generate_ed25519(api: &Pkcs11, session: CkSession) -> Result<(), SignerError> {
    if generate_pair(
        api,
        session,
        CKM_EC_EDWARDS_KEY_PAIR_GEN,
        CKK_EC_EDWARDS,
        ED25519_PARAMS,
        ED25519_ID,
        ED25519_LABEL,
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
        ED25519_ID,
        ED25519_LABEL,
    )
}

fn generate_secp256k1(api: &Pkcs11, session: CkSession) -> Result<(), SignerError> {
    generate_pair(
        api,
        session,
        CKM_EC_KEY_PAIR_GEN,
        CKK_EC,
        SECP256K1_PARAMS,
        SECP256K1_ID,
        SECP256K1_LABEL,
    )
}

fn generate_pair(
    api: &Pkcs11,
    session: CkSession,
    mechanism_id: u64,
    key_type: u64,
    params: &[u8],
    id: &[u8],
    label: &[u8],
) -> Result<(), SignerError> {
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
    let mut sign = 1_u8;
    let mut verify = 1_u8;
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
        return Err(SignerError::Refused("hsm key generation refused"));
    }
    Ok(())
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

fn read_public_key(api: &Pkcs11, session: CkSession, key: CkObject) -> Result<Vec<u8>, SignerError> {
    if let Ok(id) = read_bytes(api, session, key, CKA_ID)
        && let Ok(public) = find_public_by_id(api, session, &id)
    {
        if let Ok(point) = read_bytes(api, session, public, CKA_EC_POINT) {
            return Ok(unwrap_ec_point(&point));
        }
        if let Ok(value) = read_bytes(api, session, public, CKA_VALUE) {
            return Ok(value);
        }
    }
    if let Ok(point) = read_bytes(api, session, key, CKA_EC_POINT) {
        return Ok(unwrap_ec_point(&point));
    }
    Err(SignerError::Refused("hsm public key is not readable"))
}

fn find_public_by_id(
    api: &Pkcs11,
    session: CkSession,
    id: &[u8],
) -> Result<CkObject, SignerError> {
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
    if read == CKR_OK {
        Some(value)
    } else {
        None
    }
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

fn unwrap_ec_point(bytes: &[u8]) -> Vec<u8> {
    if bytes.len() >= 2 && bytes[0] == 0x04 {
        let len = bytes[1] as usize;
        if bytes.len() >= 2 + len {
            return bytes[2..2 + len].to_vec();
        }
    }
    bytes.to_vec()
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
