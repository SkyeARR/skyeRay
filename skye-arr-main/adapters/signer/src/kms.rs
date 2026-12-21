//! KMS and PKCS#11 sidecar. This process never sees the private key.
//!
//! `SKYE_KMS_URL` is `http://host:port` of an operator sidecar. The sidecar
//! calls cloud KMS or a PKCS#11 module. A useful IAM policy for that sidecar,
//! and not for this process, is:
//!
//! ```text
//! {
//!   "Effect": "Allow",
//!   "Action": ["kms:Sign"],
//!   "Resource": "arn:aws:kms:REGION:ACCOUNT:key/KEY_ID"
//! }
//! ```
//!
//! Do not grant `kms:CreateKey`, `kms:Decrypt`, or `kms:GetSecretValue`.
//! This crate does not log the request body or the signature.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use port_signer::{KeyPhase, KeyRecord, PortSigner, SignerError};

const MAX_BODY: usize = 8 * 1024;

/// Public description of a remote key. No secret bytes.
#[derive(Clone, Debug)]
pub struct KmsConfig {
    /// `http://host:port` of the sidecar. No path, no userinfo.
    pub url: String,
    /// Key id the sidecar already holds. Not a key.
    pub key_id: String,
    /// Public key bytes, hex. Used to verify. Not a secret.
    pub public_hex: String,
}

/// Signer that asks a sidecar to sign. `rotate` and `destroy` refuse.
pub struct KmsSigner {
    host: String,
    port: u16,
    key_id: String,
    public_key: Vec<u8>,
}

impl KmsSigner {
    /// Check the config. Does not connect and does not log the fields.
    pub fn open(config: &KmsConfig) -> Result<Self, SignerError> {
        let (host, port) = parse_kms_origin(&config.url)?;
        if !token(&config.key_id) {
            return Err(SignerError::Refused("kms key id rejected"));
        }
        let public_key = hex::decode(config.public_hex.trim())
            .map_err(|_| SignerError::Refused("kms public key is not hex"))?;
        if public_key.len() != 32 && public_key.len() != 33 && public_key.len() != 65 {
            return Err(SignerError::Refused("kms public key must be 32, 33, or 65 bytes"));
        }
        Ok(Self {
            host,
            port,
            key_id: config.key_id.clone(),
            public_key,
        })
    }

    fn post(&self, domain: &[u8], message: &[u8]) -> Result<Vec<u8>, SignerError> {
        let body = format!(
            "{{\"key_id\":\"{}\",\"domain_hex\":\"{}\",\"message_hex\":\"{}\"}}",
            self.key_id,
            hex::encode(domain),
            hex::encode(message)
        );
        let raw = http_post(&self.host, self.port, &body)?;
        let text = std::str::from_utf8(&raw).map_err(|_| SignerError::Seal("kms response rejected".into()))?;
        let marker = "\"signature_hex\":\"";
        let start = text
            .find(marker)
            .ok_or_else(|| SignerError::Seal("kms response rejected".into()))?
            + marker.len();
        let rest = &text[start..];
        let end = rest
            .find('"')
            .ok_or_else(|| SignerError::Seal("kms response rejected".into()))?;
        let signature = hex::decode(&rest[..end]).map_err(|_| SignerError::Seal("kms signature rejected".into()))?;
        if signature.is_empty() || signature.len() > 512 {
            return Err(SignerError::Seal("kms signature rejected".into()));
        }
        Ok(signature)
    }
}

impl PortSigner for KmsSigner {
    fn key_id(&self) -> Result<String, SignerError> {
        Ok(self.key_id.clone())
    }

    fn phase(&self) -> Result<KeyPhase, SignerError> {
        Ok(KeyPhase::Active)
    }

    fn public_key(&self) -> Result<Vec<u8>, SignerError> {
        Ok(self.public_key.clone())
    }

    fn sign(&self, domain: &[u8], message: &[u8]) -> Result<Vec<u8>, SignerError> {
        if domain.is_empty() || message.is_empty() || message.len() > 64 * 1024 {
            return Err(SignerError::Refused("empty domain or message"));
        }
        self.post(domain, message)
    }

    fn sign_chain(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        if payload.is_empty() || payload.len() > 64 * 1024 {
            return Err(SignerError::Refused("empty domain or message"));
        }
        self.post(b"skye-arr/chain/v1", payload)
    }

    fn rotate(&self, _passphrase: &str) -> Result<KeyRecord, SignerError> {
        Err(SignerError::Refused(
            "kms rotation is the operator's, not this process",
        ))
    }

    fn destroy(&self) -> Result<(), SignerError> {
        Err(SignerError::Refused(
            "kms destroy is the operator's, not this process",
        ))
    }
}

fn token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_' || byte == b':')
}

fn parse_kms_origin(endpoint: &str) -> Result<(String, u16), SignerError> {
    let rest = endpoint
        .strip_prefix("http://")
        .ok_or(SignerError::Refused("kms url must be http://host:port"))?;
    if rest.contains('@') || rest.contains('/') || rest.contains('?') {
        return Err(SignerError::Refused("kms url must be host and port only"));
    }
    let (host, port_text) = rest
        .rsplit_once(':')
        .ok_or(SignerError::Refused("kms url needs a port"))?;
    if host.is_empty() || host.len() > 253 {
        return Err(SignerError::Refused("kms host rejected"));
    }
    let port: u16 = port_text
        .parse()
        .map_err(|_| SignerError::Refused("kms port rejected"))?;
    if port == 0 {
        return Err(SignerError::Refused("kms port rejected"));
    }
    Ok((host.to_owned(), port))
}

fn http_post(host: &str, port: u16, body: &str) -> Result<Vec<u8>, SignerError> {
    let mut stream = TcpStream::connect((host, port))
        .map_err(|_| SignerError::Seal("kms sidecar unreachable".into()))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|_| SignerError::Seal("kms timeout rejected".into()))?;
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(|_| SignerError::Seal("kms timeout rejected".into()))?;
    let request = format!(
        "POST /sign HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|_| SignerError::Seal("kms write failed".into()))?;
    let mut raw = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        if raw.len() > MAX_BODY + 4096 {
            return Err(SignerError::Refused("kms response is too large"));
        }
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
            Err(_) => return Err(SignerError::Seal("kms read failed".into())),
        }
    }
    let marker = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| SignerError::Seal("kms response rejected".into()))?;
    let body = &raw[marker + 4..];
    if body.len() > MAX_BODY {
        return Err(SignerError::Refused("kms response is too large"));
    }
    Ok(body.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_a_bad_public_key_without_connecting() {
        let config = KmsConfig {
            url: "http://127.0.0.1:9".into(),
            key_id: "desk-key".into(),
            public_hex: "abcd".into(),
        };
        assert!(KmsSigner::open(&config).is_err());
        assert!(parse_kms_origin("https://example.com:443").is_err());
    }
}
