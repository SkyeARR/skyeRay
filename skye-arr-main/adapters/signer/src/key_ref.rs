//! KMS key references and a mock signer.
//!
//! Compiled only with `--features kms`. This module does not link `aws-sdk-kms`
//! or a GCP client. Those crates are a new trust root: `aws-sdk-kms` pulls the
//! smithy runtime and its HTTP stack, each of which needs a `safe-to-deploy`
//! audit rather than another waiver. The owner signs that cost before the
//! dependency is added. Until then, [`MockKmsSigner`] returns a fixed signature
//! and does not open a socket.
//!
//! Production shape, not compiled here: `aws_sdk_kms::Client::sign(...).send().await`.
//! The private key stays inside KMS. This process would see only the signature.
//! Key references are `aws-kms://arn:...` and `gcp-kms://projects/...`.

use port_signer::SignerError;

/// Which KMS the reference names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyScheme {
    /// `aws-kms://`.
    Aws,
    /// `gcp-kms://`.
    Gcp,
}

/// Parsed key reference. `resource` is an ARN or a GCP resource name, not key bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyRef {
    /// Scheme.
    pub scheme: KeyScheme,
    /// Resource path after the scheme. No secret.
    pub resource: String,
}

/// Parse `aws-kms://` or `gcp-kms://`. Any other scheme is refused.
pub fn parse_key_ref(value: &str) -> Result<KeyRef, SignerError> {
    let (scheme, rest) = if let Some(rest) = value.strip_prefix("aws-kms://") {
        (KeyScheme::Aws, rest)
    } else if let Some(rest) = value.strip_prefix("gcp-kms://") {
        (KeyScheme::Gcp, rest)
    } else {
        return Err(SignerError::Refused(
            "key reference scheme is not aws-kms or gcp-kms",
        ));
    };
    if rest.is_empty()
        || rest.len() > 512
        || rest.bytes().any(|byte| byte < 0x20 || byte == 0x7f || byte == b' ')
    {
        return Err(SignerError::Refused("key reference rejected"));
    }
    Ok(KeyRef {
        scheme,
        resource: rest.to_owned(),
    })
}

/// Mock KMS. Fixed signature, no network, no private key.
pub struct MockKmsSigner {
    signature: Vec<u8>,
}

impl MockKmsSigner {
    /// A 64-byte stand-in signature.
    pub fn fixed() -> Self {
        Self {
            signature: vec![0x11; 64],
        }
    }

    /// Sign a digest. Empty input is refused. The result is the fixed signature.
    pub fn sign(&self, digest: &[u8]) -> Result<Vec<u8>, SignerError> {
        if digest.is_empty() || digest.len() > 128 {
            return Err(SignerError::Refused("kms digest rejected"));
        }
        Ok(self.signature.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_scheme_is_refused() {
        assert!(parse_key_ref("pkcs11://slot/0").is_err());
        assert!(parse_key_ref("vault://secret").is_err());
        assert!(parse_key_ref("aws-kms://").is_err());
        let aws = match parse_key_ref("aws-kms://arn:aws:kms:us-east-1:1:key/abc") {
            Ok(key) => key,
            Err(err) => panic!("{err}"),
        };
        assert_eq!(aws.scheme, KeyScheme::Aws);
        let gcp = match parse_key_ref("gcp-kms://projects/p/locations/l/keyRings/r/cryptoKeys/k") {
            Ok(key) => key,
            Err(err) => panic!("{err}"),
        };
        assert_eq!(gcp.scheme, KeyScheme::Gcp);
        let mock = MockKmsSigner::fixed();
        assert_eq!(mock.sign(&[1, 2, 3]).map(|bytes| bytes.len()), Ok(64));
        assert!(mock.sign(&[]).is_err());
    }
}
